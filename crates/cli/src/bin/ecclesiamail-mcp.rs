//! Local permission-gated JSON-RPC 2.0 MCP server binary (`ecclesiamail-mcp`).
//!
//! Enforces strict deny-by-default permissions. Tool permissions (especially `mail.send`) cannot
//! be self-authorized via CLI flags; they must be loaded from an explicit Settings-managed
//! `mcp_grants.json` policy file via `--grants-file <PATH>`.
//!
//! Backing store options:
//! - `--vault <DIR>`: opens an encrypted EcclesiaMail `VaultPool` (`<DIR>/vault.db`) unlocked via
//!   the OS enclave key store, serving live search/read and persisting drafts/outbound send queues.
//! - `--mbox <PATH>`: loads a local RFC 4155 `.mbox` archive for portable read/search access.

use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use ecclesiamail_cli::{LocalMailStore, McpServer, PermissionGrantTable, serve_stdio};

fn main() -> ExitCode {
    let mut grants_file: Option<PathBuf> = None;
    let mut vault_dir: Option<PathBuf> = None;
    let mut mbox_file: Option<PathBuf> = None;
    let mut account_override: Option<String> = None;

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--grants-file" => {
                if let Some(p) = args.get(i + 1) {
                    grants_file = Some(PathBuf::from(p));
                    i += 1;
                }
            }
            "--vault" => {
                if let Some(p) = args.get(i + 1) {
                    vault_dir = Some(PathBuf::from(p));
                    i += 1;
                }
            }
            "--mbox" => {
                if let Some(p) = args.get(i + 1) {
                    mbox_file = Some(PathBuf::from(p));
                    i += 1;
                }
            }
            "--account" => {
                if let Some(addr) = args.get(i + 1) {
                    account_override = Some(addr.clone());
                    i += 1;
                }
            }
            "--grant-send" => {
                eprintln!(
                    "ecclesiamail-mcp: refusing --grant-send CLI flag; mail.send must be enabled in a Settings-managed --grants-file"
                );
                return ExitCode::FAILURE;
            }
            _ => {}
        }
        i += 1;
    }

    if vault_dir.is_some() && mbox_file.is_some() {
        eprintln!("ecclesiamail-mcp: specify either --vault <DIR> or --mbox <PATH>, not both");
        return ExitCode::FAILURE;
    }

    let grants = match grants_file {
        Some(path) => match PermissionGrantTable::load_from_grant_file(&path) {
            Ok(table) => table,
            Err(err) => {
                eprintln!("ecclesiamail-mcp: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => PermissionGrantTable::deny_all(),
    };

    let mut server = if let Some(dir) = vault_dir {
        match McpServer::open_vault(grants, &dir, account_override) {
            Ok(srv) => srv,
            Err(err) => {
                eprintln!("ecclesiamail-mcp: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let account = account_override.unwrap_or_else(|| "user@localhost.localdomain".to_owned());
        let store = match mbox_file {
            Some(path) => match LocalMailStore::load_from_mbox(account, &path) {
                Ok(loaded) => loaded,
                Err(err) => {
                    eprintln!("ecclesiamail-mcp: failed loading mbox archive: {err}");
                    return ExitCode::FAILURE;
                }
            },
            None => LocalMailStore::new(account),
        };
        McpServer::new(grants, store)
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    match serve_stdio(&mut server, stdin.lock(), stdout.lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ecclesiamail-mcp error: {err}");
            ExitCode::FAILURE
        }
    }
}
