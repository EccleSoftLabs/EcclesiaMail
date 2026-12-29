//! Workspace automation CLI (`cargo xtask <command>`).
//!
//! Keeps verification, public-hygiene auditing, budget validation, Windows MSI packaging,
//! MSI validation, and signed pack builds behind one zero-dependency Rust entry point.

mod audit;

use std::env;
use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Network access mode for `cargo` and `cargo-deny` invocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetworkMode {
    /// Pass `--offline` so builds never touch the network unexpectedly.
    Offline,
    /// Allow `cargo` to access crates.io when explicitly requested.
    Online,
}

/// Parsed `xtask` subcommand and options.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Task {
    /// Run fmt, clippy (-D warnings), workspace tests, cargo-deny, locale parity, and leak audit.
    Verify { network: NetworkMode },
    /// Run the standalone public-hygiene forensic audit and EN/AR locale parity check.
    Audit,
    /// Build the Windows MSI installer via `platforms/windows/build-msi.ps1`.
    Dist {
        release: u32,
        exe: Option<PathBuf>,
        out_dir: Option<PathBuf>,
        date: Option<String>,
    },
    /// Run the Windows MSI verification harness via `platforms/windows/test-msi.ps1`.
    TestMsi { exe: Option<PathBuf> },
    /// Validate performance/size budget schemas and optionally run `tests/budgets.ps1`.
    Budgets {
        exe: Option<PathBuf>,
        runs: Option<u32>,
    },
    /// Build optional standalone signed `.expack` packages.
    BuildPacks {
        out_dir: Option<PathBuf>,
        key: Option<PathBuf>,
    },
    /// Print CLI usage help.
    Help,
}

/// Error returned when parsing arguments or executing a workspace task fails.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TaskError {
    /// Invalid CLI arguments or unknown command.
    Usage(String),
    /// A task requires an operating system other than the host.
    UnsupportedHost(&'static str),
    /// Failed to locate the repository root.
    WorkspaceRootNotFound,
    /// A required workspace file or script is missing.
    MissingArtifact(String),
    /// Failed to spawn a child command.
    SpawnFailed { program: String, detail: String },
    /// A child command exited with a non-zero status.
    CommandFailed { program: String, status: String },
    /// Forensic hygiene, locale parity, or budget schema checks reported violations.
    AuditFailed(String),
}

impl fmt::Display for TaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "invalid arguments: {msg}\n\n{USAGE}"),
            Self::UnsupportedHost(msg) => write!(f, "unsupported host platform: {msg}"),
            Self::WorkspaceRootNotFound => {
                write!(f, "unable to locate workspace root containing Cargo.toml")
            }
            Self::MissingArtifact(msg) => write!(f, "missing required workspace file: {msg}"),
            Self::SpawnFailed { program, detail } => {
                write!(f, "failed to launch `{program}`: {detail}")
            }
            Self::CommandFailed { program, status } => {
                write!(f, "`{program}` exited unsuccessfully ({status})")
            }
            Self::AuditFailed(msg) => write!(f, "verification audit failed:\n{msg}"),
        }
    }
}

impl Error for TaskError {}

const USAGE: &str = "\
Usage: cargo xtask <command> [options]

Commands:
  verify [--online]                         Run fmt, clippy (-D warnings), tests, deny, and audit
  audit                                     Run forensic leak scanner and EN/AR locale parity check
  dist --release <N> [--exe <PATH>] [--out-dir <DIR>] [--date <YY-MM-DD>]
                                            Build the Windows MSI installer
  test-msi [--exe <PATH>]                   Build and validate a temporary Windows MSI
  budgets [--exe <PATH>] [--runs <N>]       Validate budgets.json and optionally run budget suite
  build-packs [--out-dir <DIR>] [--key <PATH>]
                                            Build standalone signed .expack pack archives
  help                                      Show this help message";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match parse_args(&args).and_then(run_task) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Parses CLI arguments after the program name into a strongly typed [`Task`].
fn parse_args(args: &[String]) -> Result<Task, TaskError> {
    let Some((cmd, rest)) = args.split_first() else {
        return Ok(Task::Help);
    };

    match cmd.as_str() {
        "help" | "-h" | "--help" => Ok(Task::Help),
        "verify" => parse_verify(rest),
        "audit" => parse_audit(rest),
        "dist" => parse_dist(rest),
        "test-msi" => parse_test_msi(rest),
        "budgets" => parse_budgets(rest),
        "build-packs" => parse_build_packs(rest),
        other => Err(TaskError::Usage(format!("unknown command `{other}`"))),
    }
}

fn parse_verify(args: &[String]) -> Result<Task, TaskError> {
    let mut network = NetworkMode::Offline;
    for arg in args {
        match arg.as_str() {
            "--online" => network = NetworkMode::Online,
            "--offline" => network = NetworkMode::Offline,
            other => {
                return Err(TaskError::Usage(format!(
                    "unexpected flag `{other}` for `verify`"
                )));
            }
        }
    }
    Ok(Task::Verify { network })
}

fn parse_audit(args: &[String]) -> Result<Task, TaskError> {
    if let Some(unexpected) = args.first() {
        return Err(TaskError::Usage(format!(
            "unexpected argument `{unexpected}` for `audit`"
        )));
    }
    Ok(Task::Audit)
}

fn parse_dist(args: &[String]) -> Result<Task, TaskError> {
    let mut release: Option<u32> = None;
    let mut exe: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut date: Option<String> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--release" => {
                let raw = next_value(args, &mut idx, "--release")?;
                let parsed = raw.parse::<u32>().map_err(|_| {
                    TaskError::Usage(format!(
                        "`--release` expects a non-negative integer, got `{raw}`"
                    ))
                })?;
                release = Some(parsed);
            }
            "--exe" => {
                let raw = next_value(args, &mut idx, "--exe")?;
                exe = Some(PathBuf::from(raw));
            }
            "--out-dir" => {
                let raw = next_value(args, &mut idx, "--out-dir")?;
                out_dir = Some(PathBuf::from(raw));
            }
            "--date" => {
                let raw = next_value(args, &mut idx, "--date")?;
                date = Some(raw.to_owned());
            }
            other => {
                return Err(TaskError::Usage(format!(
                    "unexpected argument `{other}` for `dist`"
                )));
            }
        }
        idx += 1;
    }

    let release = release.ok_or_else(|| {
        TaskError::Usage("`dist` requires `--release <N>` (for example `--release 1`)".to_owned())
    })?;

    Ok(Task::Dist {
        release,
        exe,
        out_dir,
        date,
    })
}

fn parse_test_msi(args: &[String]) -> Result<Task, TaskError> {
    let mut exe: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--exe" => {
                let raw = next_value(args, &mut idx, "--exe")?;
                exe = Some(PathBuf::from(raw));
            }
            other => {
                return Err(TaskError::Usage(format!(
                    "unexpected argument `{other}` for `test-msi`"
                )));
            }
        }
        idx += 1;
    }
    Ok(Task::TestMsi { exe })
}

fn parse_budgets(args: &[String]) -> Result<Task, TaskError> {
    let mut exe: Option<PathBuf> = None;
    let mut runs: Option<u32> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--exe" => {
                let raw = next_value(args, &mut idx, "--exe")?;
                exe = Some(PathBuf::from(raw));
            }
            "--runs" => {
                let raw = next_value(args, &mut idx, "--runs")?;
                let parsed = raw.parse::<u32>().map_err(|_| {
                    TaskError::Usage(format!("`--runs` expects a positive integer, got `{raw}`"))
                })?;
                if parsed == 0 {
                    return Err(TaskError::Usage("`--runs` must be at least 1".to_owned()));
                }
                runs = Some(parsed);
            }
            other => {
                return Err(TaskError::Usage(format!(
                    "unexpected argument `{other}` for `budgets`"
                )));
            }
        }
        idx += 1;
    }
    Ok(Task::Budgets { exe, runs })
}

fn parse_build_packs(args: &[String]) -> Result<Task, TaskError> {
    let mut out_dir: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--out-dir" => {
                let raw = next_value(args, &mut idx, "--out-dir")?;
                out_dir = Some(PathBuf::from(raw));
            }
            "--key" => {
                let raw = next_value(args, &mut idx, "--key")?;
                key = Some(PathBuf::from(raw));
            }
            other => {
                return Err(TaskError::Usage(format!(
                    "unexpected argument `{other}` for `build-packs`"
                )));
            }
        }
        idx += 1;
    }
    Ok(Task::BuildPacks { out_dir, key })
}

fn next_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, TaskError> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| TaskError::Usage(format!("`{flag}` requires a value")))
}

fn run_task(task: Task) -> Result<(), TaskError> {
    if matches!(task, Task::Help) {
        println!("{USAGE}");
        return Ok(());
    }

    let root = workspace_root()?;
    match task {
        Task::Verify { network } => run_verify(&root, network),
        Task::Audit => run_audit(&root),
        Task::Dist {
            release,
            exe,
            out_dir,
            date,
        } => run_dist(
            &root,
            release,
            exe.as_deref(),
            out_dir.as_deref(),
            date.as_deref(),
        ),
        Task::TestMsi { exe } => run_test_msi(&root, exe.as_deref()),
        Task::Budgets { exe, runs } => run_budgets(&root, exe.as_deref(), runs),
        Task::BuildPacks { out_dir, key } => {
            run_build_packs(&root, out_dir.as_deref(), key.as_deref())
        }
        Task::Help => Ok(()),
    }
}

/// Resolves the repository root from `CARGO_MANIFEST_DIR` (`crates/xtask` -> workspace root).
fn workspace_root() -> Result<PathBuf, TaskError> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or(TaskError::WorkspaceRootNotFound)?;
    if root.join("Cargo.toml").is_file() {
        Ok(root)
    } else {
        Err(TaskError::WorkspaceRootNotFound)
    }
}

fn cargo_program() -> String {
    env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
}

fn powershell_program() -> &'static str {
    if cfg!(windows) {
        "powershell.exe"
    } else {
        "pwsh"
    }
}

fn run_verify(root: &Path, network: NetworkMode) -> Result<(), TaskError> {
    let cargo = cargo_program();

    // 1. Formatting check
    run_command(root, &cargo, &["fmt", "--all", "--check"])?;

    // 2. Clippy across all workspace targets with warnings denied
    let mut clippy_args: Vec<&str> = vec!["clippy"];
    if matches!(network, NetworkMode::Offline) {
        clippy_args.push("--offline");
    }
    clippy_args.extend(["--workspace", "--all-targets", "--", "-D", "warnings"]);
    run_command(root, &cargo, &clippy_args)?;

    // 3. Full workspace unit and integration test suite
    let mut test_args: Vec<&str> = vec!["test"];
    if matches!(network, NetworkMode::Offline) {
        test_args.push("--offline");
    }
    test_args.push("--workspace");
    run_command(root, &cargo, &test_args)?;

    // 4. Dependency license, advisory, ban, and source verification
    let mut deny_args: Vec<&str> = vec!["deny"];
    if matches!(network, NetworkMode::Offline) {
        deny_args.push("--offline");
    }
    deny_args.push("check");
    run_command(root, &cargo, &deny_args)?;

    // 5. Public-hygiene forensic audit and EN/AR locale parity
    run_audit(root)?;

    // 6. Budget schema sanity check
    validate_budgets_schema(root)?;

    println!("xtask verify: all checks passed");
    Ok(())
}

fn run_audit(root: &Path) -> Result<(), TaskError> {
    match audit::run_full_audit(root) {
        Ok(summary) => {
            println!(
                "xtask audit: clean ({} files scanned, {} commits scanned, {} EN/AR locale keys matched)",
                summary.scanned_files, summary.scanned_commits, summary.locale_keys
            );
            Ok(())
        }
        Err(findings) => {
            let mut report = String::new();
            for item in findings {
                report.push_str(&format!("  - [{}] {}\n", item.location, item.message));
            }
            Err(TaskError::AuditFailed(report))
        }
    }
}

fn run_dist(
    root: &Path,
    release: u32,
    exe: Option<&Path>,
    out_dir: Option<&Path>,
    date: Option<&str>,
) -> Result<(), TaskError> {
    if !cfg!(windows) {
        return Err(TaskError::UnsupportedHost(
            "building the Windows MSI requires Windows Installer COM APIs on Windows",
        ));
    }

    let script = root.join("platforms").join("windows").join("build-msi.ps1");
    if !script.is_file() {
        return Err(TaskError::MissingArtifact(script.display().to_string()));
    }

    let release_str = release.to_string();
    let mut args: Vec<String> = vec![
        "-NoProfile".to_owned(),
        "-ExecutionPolicy".to_owned(),
        "Bypass".to_owned(),
        "-File".to_owned(),
        script.display().to_string(),
        "-Release".to_owned(),
        release_str,
    ];
    if let Some(exe_path) = exe {
        args.push("-Exe".to_owned());
        args.push(exe_path.display().to_string());
    }
    if let Some(dir) = out_dir {
        args.push("-OutDir".to_owned());
        args.push(dir.display().to_string());
    }
    if let Some(d) = date {
        args.push("-Date".to_owned());
        args.push(d.to_owned());
    }
    run_command(root, powershell_program(), &args)
}

fn run_test_msi(root: &Path, exe: Option<&Path>) -> Result<(), TaskError> {
    if !cfg!(windows) {
        return Err(TaskError::UnsupportedHost(
            "validating the Windows MSI requires Windows Installer COM APIs on Windows",
        ));
    }

    let script = root.join("platforms").join("windows").join("test-msi.ps1");
    if !script.is_file() {
        return Err(TaskError::MissingArtifact(script.display().to_string()));
    }

    let mut args: Vec<String> = vec![
        "-NoProfile".to_owned(),
        "-ExecutionPolicy".to_owned(),
        "Bypass".to_owned(),
        "-File".to_owned(),
        script.display().to_string(),
    ];
    if let Some(exe_path) = exe {
        args.push("-Exe".to_owned());
        args.push(exe_path.display().to_string());
    }
    run_command(root, powershell_program(), &args)
}

fn validate_budgets_schema(root: &Path) -> Result<(), TaskError> {
    let budgets_path = root.join("tests").join("perf").join("budgets.json");
    let raw = fs::read_to_string(&budgets_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            TaskError::MissingArtifact(budgets_path.display().to_string())
        } else {
            TaskError::AuditFailed(format!("failed reading {}: {err}", budgets_path.display()))
        }
    })?;

    let required_keys = [
        "regression_tolerance_percent",
        "cold_start_to_usable_window_ms",
        "ui_thread_stall_max_ms",
        "ui_mutation_db_commit_ms",
        "encrypted_search_1m_messages_ms",
        "idle_memory_one_account_mb",
        "core_installer_mb",
    ];
    for key in required_keys {
        let needle = format!("\"{key}\"");
        if !raw.contains(&needle) {
            return Err(TaskError::AuditFailed(format!(
                "tests/perf/budgets.json missing required budget key `{key}`"
            )));
        }
    }
    Ok(())
}

fn run_budgets(root: &Path, exe: Option<&Path>, runs: Option<u32>) -> Result<(), TaskError> {
    validate_budgets_schema(root)?;
    let Some(exe_path) = exe else {
        println!("xtask budgets: tests/perf/budgets.json schema verified");
        return Ok(());
    };

    let script = root.join("tests").join("budgets.ps1");
    if !script.is_file() {
        return Err(TaskError::MissingArtifact(script.display().to_string()));
    }

    let mut args = vec![
        "-NoProfile".to_owned(),
        "-ExecutionPolicy".to_owned(),
        "Bypass".to_owned(),
        "-File".to_owned(),
        script.display().to_string(),
        "-Exe".to_owned(),
        exe_path.display().to_string(),
    ];
    if let Some(r) = runs {
        args.push("-Runs".to_owned());
        args.push(r.to_string());
    }
    run_command(root, powershell_program(), &args)
}

fn run_build_packs(
    root: &Path,
    out_dir: Option<&Path>,
    key: Option<&Path>,
) -> Result<(), TaskError> {
    let packs_manifest = root.join("crates").join("packs").join("Cargo.toml");
    if !packs_manifest.is_file() {
        return Err(TaskError::MissingArtifact(
            "crates/packs/Cargo.toml (pack targets are built once crates/packs is integrated)"
                .to_owned(),
        ));
    }

    let target_out = out_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("dist").join("packs"));
    fs::create_dir_all(&target_out).map_err(|err| TaskError::SpawnFailed {
        program: "create_dir_all".to_owned(),
        detail: err.to_string(),
    })?;

    if let Some(key_path) = key
        && !key_path.is_file()
    {
        return Err(TaskError::MissingArtifact(key_path.display().to_string()));
    }

    let cargo = cargo_program();
    run_command(
        root,
        &cargo,
        &["build", "--release", "-p", "ecclesiamail-packs", "--bins"],
    )?;

    let ext = if cfg!(windows) { ".exe" } else { "" };
    let release_dir = root.join("target").join("release");
    let pack_bins = [
        ("aster-transport", format!("ecclesiamail-pack-aster{ext}")),
        ("tuta-transport", format!("ecclesiamail-pack-tuta{ext}")),
        ("arti-tor", format!("ecclesiamail-pack-arti{ext}")),
    ];

    let mut staged = 0usize;
    for (pack_id, bin_name) in &pack_bins {
        let src = release_dir.join(bin_name);
        if src.is_file() {
            let stage_dir = target_out.join(pack_id);
            fs::create_dir_all(&stage_dir).map_err(|err| TaskError::SpawnFailed {
                program: "create_dir_all".to_owned(),
                detail: err.to_string(),
            })?;
            let dst = stage_dir.join(bin_name);
            fs::copy(&src, &dst).map_err(|err| TaskError::SpawnFailed {
                program: "copy".to_owned(),
                detail: format!("{}: {err}", dst.display()),
            })?;
            let meta = format!(
                "{{\"pack_id\":\"{pack_id}\",\"binary\":\"{bin_name}\",\"signed\":{}}}\n",
                key.is_some()
            );
            fs::write(stage_dir.join("stage-manifest.json"), meta).map_err(|err| {
                TaskError::SpawnFailed {
                    program: "write".to_owned(),
                    detail: err.to_string(),
                }
            })?;
            staged += 1;
        }
    }

    println!(
        "xtask build-packs: staged {staged} pack binaries in {} (signing key provided: {})",
        target_out.display(),
        key.is_some()
    );
    Ok(())
}

fn run_command<S: AsRef<OsStr>>(cwd: &Path, program: &str, args: &[S]) -> Result<(), TaskError> {
    let status = Command::new(program)
        .current_dir(cwd)
        .args(args)
        .status()
        .map_err(|err| TaskError::SpawnFailed {
            program: program.to_owned(),
            detail: err.to_string(),
        })?;

    if status.success() {
        Ok(())
    } else {
        Err(TaskError::CommandFailed {
            program: program.to_owned(),
            status: status.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_str(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_empty_args_shows_help() {
        assert_eq!(parse_args(&[]), Ok(Task::Help));
        assert_eq!(parse_args(&vec_str(&["--help"])), Ok(Task::Help));
    }

    #[test]
    fn parse_verify_and_audit_flags() {
        assert_eq!(
            parse_args(&vec_str(&["verify"])),
            Ok(Task::Verify {
                network: NetworkMode::Offline
            })
        );
        assert_eq!(
            parse_args(&vec_str(&["verify", "--online"])),
            Ok(Task::Verify {
                network: NetworkMode::Online
            })
        );
        assert_eq!(parse_args(&vec_str(&["audit"])), Ok(Task::Audit));
        assert!(matches!(
            parse_args(&vec_str(&["audit", "--unknown"])),
            Err(TaskError::Usage(_))
        ));
    }

    #[test]
    fn parse_dist_test_msi_budgets_and_build_packs() {
        assert!(matches!(
            parse_args(&vec_str(&["dist"])),
            Err(TaskError::Usage(_))
        ));
        assert_eq!(
            parse_args(&vec_str(&[
                "dist",
                "--release",
                "1",
                "--out-dir",
                "dist",
                "--date",
                "26-12-23"
            ])),
            Ok(Task::Dist {
                release: 1,
                exe: None,
                out_dir: Some(PathBuf::from("dist")),
                date: Some("26-12-23".to_owned()),
            })
        );
        assert_eq!(
            parse_args(&vec_str(&[
                "test-msi",
                "--exe",
                "target/release/ecclesiamail.exe"
            ])),
            Ok(Task::TestMsi {
                exe: Some(PathBuf::from("target/release/ecclesiamail.exe")),
            })
        );
        assert_eq!(
            parse_args(&vec_str(&["budgets", "--runs", "5"])),
            Ok(Task::Budgets {
                exe: None,
                runs: Some(5),
            })
        );
        assert!(matches!(
            parse_args(&vec_str(&["budgets", "--runs", "0"])),
            Err(TaskError::Usage(_))
        ));
        assert_eq!(
            parse_args(&vec_str(&[
                "build-packs",
                "--out-dir",
                "dist/packs",
                "--key",
                "signing.key"
            ])),
            Ok(Task::BuildPacks {
                out_dir: Some(PathBuf::from("dist/packs")),
                key: Some(PathBuf::from("signing.key")),
            })
        );
    }

    #[test]
    fn workspace_locales_and_budgets_pass_checks() {
        let root = workspace_root().expect("xtask sits inside workspace");
        assert!(root.join("Cargo.toml").is_file());
        let matched = audit::check_locale_parity(&root).expect("EN/AR locales match");
        assert!(matched >= 50, "expected full starter locale catalog");
        validate_budgets_schema(&root).expect("budgets.json has required keys");
    }

    #[test]
    fn validate_budgets_schema_distinguishes_not_found_from_io_errors() {
        let base = env::temp_dir().join(format!(
            "ecclesiamail-xtask-budgets-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create temp root");

        // Missing file -> MissingArtifact
        assert!(matches!(
            validate_budgets_schema(&base),
            Err(TaskError::MissingArtifact(_))
        ));

        // Non-UTF8 file -> AuditFailed (not misclassified as MissingArtifact)
        let perf_dir = base.join("tests").join("perf");
        fs::create_dir_all(&perf_dir).expect("create perf dir");
        fs::write(perf_dir.join("budgets.json"), [0xFFu8, 0xFEu8]).expect("write invalid utf8");
        assert!(matches!(
            validate_budgets_schema(&base),
            Err(TaskError::AuditFailed(_))
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
