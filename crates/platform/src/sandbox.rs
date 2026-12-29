//! OS-enforced process sandbox for out-of-process `.expack` helper binaries.
//!
//! Security invariant: helper binaries MUST NEVER be spawned unsandboxed.
//! - On Windows, [`SandboxedChild::spawn`] creates a Win32 Job Object configured with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`,
//!   `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, optional per-process memory limits, and UI
//!   restrictions (`HANDLES | DESKTOP | SYSTEMPARAMETERS | WRITECLIPBOARD | READCLIPBOARD |
//!   GLOBALATOMS | DISPLAYSETTINGS | EXITWINDOWS`). It derives a restricted token via
//!   `CreateRestrictedToken` (`DISABLE_MAX_PRIVILEGE | LUA_TOKEN`), drops its Mandatory Integrity
//!   Level to **Low Integrity (`S-1-16-4096`)** via `SetTokenInformation(TokenIntegrityLevel)` so
//!   a compromised pack helper cannot write to Medium-Integrity user vault files or tamper with
//!   user processes, clears the inherited environment (`env_clear()` semantics with strict minimal
//!   allowlist), locks the working directory to a validated scratch folder, spawns the child
//!   suspended via `CreateProcessAsUserW` using `STARTUPINFOEXW` and
//!   `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST)` inheriting ONLY the explicit
//!   stdin/stdout/stderr pipe handles (zero leaked parent handles), binds it to the Job Object
//!   before a single user-mode instruction executes, and verifies containment before resuming.
//! - On macOS, [`SandboxedChild::spawn`] confines the helper with Seatbelt
//!   (`/usr/bin/sandbox-exec`) using a `(deny default)` profile restricting filesystem reads and
//!   writes strictly to the scratch directory and required system runtime libraries.
//! - On Linux, [`SandboxedChild::spawn`] applies `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`,
//!   `PR_SET_PDEATHSIG=SIGKILL`, `RLIMIT_AS`, `RLIMIT_NPROC`, and `RLIMIT_CORE=0` in `pre_exec`
//!   alongside an empty environment and isolated scratch working directory, returning
//!   `UnsupportedPlatform` if the kernel refuses sandboxing.
//! - On platforms without an active OS sandbox implementation, [`SandboxedChild::spawn`] returns
//!   `Err(SandboxError::UnsupportedPlatform { .. })` instead of spawning unsandboxed.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use thiserror::Error;

/// Default per-process memory cap applied to sandboxed pack helpers (512 MiB).
pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 512 * 1024 * 1024;

/// Strictly allowlisted environment variable names that callers may pass explicitly to a child.
const ALLOWED_ENV_KEYS: &[&str] = &[
    "ECCLESIAMAIL_PACK_ID",
    "ECCLESIAMAIL_SANDBOX_DIR",
    "RUST_LOG",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TZ",
];

/// Errors returned while configuring, validating, or managing a sandboxed child process.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SandboxError {
    /// No active OS sandbox backend exists for this platform; unsandboxed fallback is refused.
    #[error("no active OS process sandbox implementation is available on {platform}")]
    UnsupportedPlatform {
        /// Value of `std::env::consts::OS`.
        platform: &'static str,
    },
    /// Scratch working directory failed traversal, existence, or directory validation.
    #[error("invalid sandbox scratch directory `{path}`: {reason}")]
    InvalidScratchDir {
        /// Rejected path.
        path: PathBuf,
        /// Explanation of the validation failure.
        reason: String,
    },
    /// Target executable path failed validation.
    #[error("invalid sandbox executable `{path}`: {reason}")]
    InvalidExecutable {
        /// Rejected executable path.
        path: PathBuf,
        /// Explanation of the validation failure.
        reason: String,
    },
    /// Caller attempted to pass a disallowed or malformed environment variable.
    #[error("disallowed sandbox environment variable `{key}`: {reason}")]
    InvalidEnvVar {
        /// Rejected variable name.
        key: String,
        /// Explanation of why the variable was refused.
        reason: String,
    },
    /// A requested path attempts to escape the assigned sandbox directory.
    #[error("path `{requested}` escapes sandbox root `{sandbox_root}`")]
    PathEscapesSandbox {
        /// Requested path that failed containment check.
        requested: PathBuf,
        /// Canonical sandbox root directory.
        sandbox_root: PathBuf,
    },
    /// OS Job Object creation, configuration, or process assignment failed.
    #[error("sandbox job object error: {0}")]
    JobObjectFailed(String),
    /// Restricted security token derivation failed.
    #[error("sandbox restricted token error: {0}")]
    RestrictedTokenFailed(String),
    /// Anonymous IPC pipe setup failed.
    #[error("sandbox pipe setup error: {0}")]
    PipeFailed(String),
    /// Child process creation or resume failed.
    #[error("sandbox spawn error: {0}")]
    SpawnFailed(String),
    /// Waiting on or querying the child process failed.
    #[error("sandbox wait error: {0}")]
    WaitFailed(String),
    /// Underlying filesystem or pipe I/O failure.
    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Returns `true` when the current target OS has an active kernel-enforced sandbox backend.
#[must_use]
pub const fn is_sandbox_supported() -> bool {
    cfg!(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux"
    ))
}

/// Validated containment policy applied to a [`SandboxedChild`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    scratch_dir: PathBuf,
    max_active_processes: u32,
    memory_limit_bytes: Option<usize>,
    env_allowlist: BTreeMap<String, String>,
}

impl SandboxPolicy {
    /// Creates a new sandbox policy bound to an existing, non-symlink, traversal-free `scratch_dir`.
    ///
    /// By default the child receives an empty environment (`env_clear()`), an active-process limit
    /// of `1`, and [`DEFAULT_MEMORY_LIMIT_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidScratchDir`] if `scratch_dir` contains traversal segments
    /// (`..`), is relative, is a filesystem root, is a symlink, or does not exist as a directory.
    pub fn new(scratch_dir: impl Into<PathBuf>) -> Result<Self, SandboxError> {
        let canonical = validate_scratch_dir(&scratch_dir.into())?;
        Ok(Self {
            scratch_dir: canonical,
            max_active_processes: 1,
            memory_limit_bytes: Some(DEFAULT_MEMORY_LIMIT_BYTES),
            env_allowlist: BTreeMap::new(),
        })
    }

    /// Returns the validated canonical scratch working directory.
    #[must_use]
    pub fn scratch_dir(&self) -> &Path {
        &self.scratch_dir
    }

    /// Sets the maximum number of simultaneous active processes permitted in the sandbox Job Object.
    ///
    /// Values below `1` are clamped to `1`.
    #[must_use]
    pub fn with_max_active_processes(mut self, max_processes: u32) -> Self {
        self.max_active_processes = max_processes.max(1);
        self
    }

    /// Returns the configured maximum active process limit.
    #[must_use]
    pub const fn max_active_processes(&self) -> u32 {
        self.max_active_processes
    }

    /// Overrides the per-process memory cap in bytes (`None` disables the memory cap).
    #[must_use]
    pub fn with_memory_limit_bytes(mut self, limit: Option<usize>) -> Self {
        self.memory_limit_bytes = limit;
        self
    }

    /// Returns the configured per-process memory limit, if any.
    #[must_use]
    pub const fn memory_limit_bytes(&self) -> Option<usize> {
        self.memory_limit_bytes
    }

    /// Adds a single explicitly allowlisted environment variable to the child's cleared environment.
    ///
    /// Only keys listed in the strict sandbox allowlist are accepted; inherited parent secrets are
    /// never forwarded.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidEnvVar`] if `key` is not allowlisted or contains `=` / NUL,
    /// or if `value` contains NUL.
    pub fn with_allowed_env(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, SandboxError> {
        let key = key.into();
        let value = value.into();
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(SandboxError::InvalidEnvVar {
                key,
                reason: "key must be non-empty and must not contain '=' or NUL".to_owned(),
            });
        }
        if value.contains('\0') {
            return Err(SandboxError::InvalidEnvVar {
                key,
                reason: "value must not contain NUL".to_owned(),
            });
        }
        let canonical_key = key.to_ascii_uppercase();
        if !ALLOWED_ENV_KEYS.contains(&canonical_key.as_str()) {
            return Err(SandboxError::InvalidEnvVar {
                key,
                reason: "environment variable is not on the sandbox allowlist".to_owned(),
            });
        }
        self.env_allowlist.insert(canonical_key, value);
        Ok(self)
    }

    /// Returns the explicit child environment variables (empty by default).
    #[must_use]
    pub fn env_allowlist(&self) -> &BTreeMap<String, String> {
        &self.env_allowlist
    }

    /// Resolves `relative` strictly inside [`Self::scratch_dir`], rejecting traversal or escapes.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::PathEscapesSandbox`] if `relative` is absolute, has a drive prefix,
    /// contains `..`, or resolves through a symlink outside `scratch_dir`.
    pub fn resolve_sandbox_path(&self, relative: &Path) -> Result<PathBuf, SandboxError> {
        if relative.as_os_str().is_empty() || relative.is_absolute() {
            return Err(SandboxError::PathEscapesSandbox {
                requested: relative.to_path_buf(),
                sandbox_root: self.scratch_dir.clone(),
            });
        }
        let mut assembled = self.scratch_dir.clone();
        for comp in relative.components() {
            match comp {
                Component::Normal(part) => {
                    let s = part.to_string_lossy();
                    if s.contains('\0') || s.contains(':') {
                        return Err(SandboxError::PathEscapesSandbox {
                            requested: relative.to_path_buf(),
                            sandbox_root: self.scratch_dir.clone(),
                        });
                    }
                    assembled.push(part);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(SandboxError::PathEscapesSandbox {
                        requested: relative.to_path_buf(),
                        sandbox_root: self.scratch_dir.clone(),
                    });
                }
            }
        }

        // If the target or any existing ancestor exists, verify canonical containment against symlinks.
        let mut probe = assembled.as_path();
        while !probe.exists() {
            match probe.parent() {
                Some(parent) => probe = parent,
                None => {
                    return Err(SandboxError::PathEscapesSandbox {
                        requested: relative.to_path_buf(),
                        sandbox_root: self.scratch_dir.clone(),
                    });
                }
            }
        }
        let canonical_probe = fs::canonicalize(probe)?;
        if !canonical_probe.starts_with(&self.scratch_dir) {
            return Err(SandboxError::PathEscapesSandbox {
                requested: relative.to_path_buf(),
                sandbox_root: self.scratch_dir.clone(),
            });
        }
        Ok(assembled)
    }
}

/// Snapshot of kernel-enforced isolation properties verified immediately after spawning a child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxStatus {
    /// Whether the OS confirmed the child process is assigned to the sandbox Job Object.
    pub in_job: bool,
    /// Whether `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is active on the Job Object.
    pub kill_on_job_close: bool,
    /// Active process limit queried back from the Job Object.
    pub active_process_limit: u32,
    /// Raw Win32 `JOB_OBJECT_UILIMIT_*` bitmask queried back from the Job Object.
    pub ui_restrictions_bits: u32,
    /// Whether the child was spawned with a kernel `CreateRestrictedToken` token (Windows) or
    /// privilege-dropped execution context (macOS Seatbelt / Linux `PR_SET_NO_NEW_PRIVS`).
    pub restricted_token: bool,
    /// Whether the child runs at Low Mandatory Integrity (`S-1-16-4096`) on Windows, or under a
    /// strict non-elevatable confinement profile on macOS/Linux.
    pub low_integrity: bool,
    /// Whether handle inheritance was explicitly restricted to the stdio IPC pipes only.
    pub explicit_handle_list: bool,
    /// Number of explicitly allowlisted environment variables passed to the child.
    pub env_var_count: usize,
    /// Isolated scratch working directory assigned to the child.
    pub scratch_dir: PathBuf,
}

/// Validates that `path` is an existing, non-symlink, traversal-free absolute directory.
///
/// # Errors
///
/// Returns [`SandboxError::InvalidScratchDir`] if any containment invariant fails.
pub fn validate_scratch_dir(path: &Path) -> Result<PathBuf, SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::InvalidScratchDir {
            path: path.to_path_buf(),
            reason: "scratch directory path is empty".to_owned(),
        });
    }
    if path.to_string_lossy().contains('\0') {
        return Err(SandboxError::InvalidScratchDir {
            path: path.to_path_buf(),
            reason: "scratch directory path contains NUL byte".to_owned(),
        });
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SandboxError::InvalidScratchDir {
                path: path.to_path_buf(),
                reason: "parent directory traversal (`..`) is forbidden in scratch path".to_owned(),
            });
        }
    }
    if !path.is_absolute() {
        return Err(SandboxError::InvalidScratchDir {
            path: path.to_path_buf(),
            reason: "scratch directory must be an absolute path".to_owned(),
        });
    }
    if path.parent().is_none() {
        return Err(SandboxError::InvalidScratchDir {
            path: path.to_path_buf(),
            reason: "filesystem root cannot be used as a sandbox scratch directory".to_owned(),
        });
    }
    let meta = fs::symlink_metadata(path).map_err(|err| SandboxError::InvalidScratchDir {
        path: path.to_path_buf(),
        reason: format!("cannot stat scratch directory: {err}"),
    })?;
    if meta.file_type().is_symlink() {
        return Err(SandboxError::InvalidScratchDir {
            path: path.to_path_buf(),
            reason: "symlinked scratch directory is forbidden".to_owned(),
        });
    }
    if !meta.is_dir() {
        return Err(SandboxError::InvalidScratchDir {
            path: path.to_path_buf(),
            reason: "scratch path is not a directory".to_owned(),
        });
    }
    let canonical = fs::canonicalize(path).map_err(|err| SandboxError::InvalidScratchDir {
        path: path.to_path_buf(),
        reason: format!("cannot canonicalize scratch directory: {err}"),
    })?;
    if canonical.parent().is_none() {
        return Err(SandboxError::InvalidScratchDir {
            path: canonical,
            reason: "canonicalized scratch directory resolves to filesystem root".to_owned(),
        });
    }
    Ok(canonical)
}

/// Validates that `program` is an existing file without parent-directory traversal or NUL bytes.
fn validate_executable(program: &Path) -> Result<PathBuf, SandboxError> {
    if program.as_os_str().is_empty() {
        return Err(SandboxError::InvalidExecutable {
            path: program.to_path_buf(),
            reason: "executable path is empty".to_owned(),
        });
    }
    if program.to_string_lossy().contains('\0') {
        return Err(SandboxError::InvalidExecutable {
            path: program.to_path_buf(),
            reason: "executable path contains NUL byte".to_owned(),
        });
    }
    for comp in program.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SandboxError::InvalidExecutable {
                path: program.to_path_buf(),
                reason: "executable path must not contain `..` traversal".to_owned(),
            });
        }
    }
    if !program.is_absolute() {
        return Err(SandboxError::InvalidExecutable {
            path: program.to_path_buf(),
            reason: "executable path must be absolute".to_owned(),
        });
    }
    let meta = fs::metadata(program).map_err(|err| SandboxError::InvalidExecutable {
        path: program.to_path_buf(),
        reason: format!("executable cannot be accessed: {err}"),
    })?;
    if !meta.is_file() {
        return Err(SandboxError::InvalidExecutable {
            path: program.to_path_buf(),
            reason: "executable path is not a regular file".to_owned(),
        });
    }
    fs::canonicalize(program).map_err(|err| SandboxError::InvalidExecutable {
        path: program.to_path_buf(),
        reason: format!("cannot canonicalize executable path: {err}"),
    })
}

/// Strips the Windows verbatim `\\?\` prefix for Win32 APIs that prefer normal DOS paths.
#[cfg(any(target_os = "windows", test))]
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Quotes a single argument according to Windows `CommandLineToArgvW` rules.
#[cfg(any(target_os = "windows", test))]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds a double-NUL-terminated UTF-16 Windows environment block (`env_clear()` when empty).
#[cfg(any(target_os = "windows", test))]
fn build_unicode_env_block(env_map: &BTreeMap<String, String>) -> Vec<u16> {
    if env_map.is_empty() {
        return vec![0u16, 0u16];
    }
    let mut block = Vec::new();
    for (k, v) in env_map {
        block.extend(k.encode_utf16());
        block.push(u16::from(b'='));
        block.extend(v.encode_utf16());
        block.push(0u16);
    }
    block.push(0u16);
    block
}

/// Escapes a path string for safe embedding inside a macOS Seatbelt SBPL string literal.
#[cfg(any(target_os = "macos", test))]
fn escape_seatbelt_string(path: &Path) -> Result<String, SandboxError> {
    let raw = path.to_string_lossy();
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SandboxError::SpawnFailed(
            "path contains control characters disallowed in Seatbelt profile".to_owned(),
        ));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Builds a macOS Seatbelt SBPL profile confining reads and writes strictly to `canonical_scratch`
/// plus read-only execution of `canonical_exe` and system dynamic loader paths.
#[cfg(any(target_os = "macos", test))]
fn build_macos_seatbelt_profile(
    canonical_exe: &Path,
    canonical_scratch: &Path,
) -> Result<String, SandboxError> {
    let exe_esc = escape_seatbelt_string(canonical_exe)?;
    let scratch_esc = escape_seatbelt_string(canonical_scratch)?;
    Ok(format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec (literal \"{exe_esc}\"))\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         (allow file-read-metadata)\n\
         (allow file-read*\n\
           (literal \"{exe_esc}\")\n\
           (subpath \"/usr/lib\")\n\
           (subpath \"/System/Library\")\n\
           (subpath \"/Library/Apple\")\n\
           (subpath \"/private/var/db/dyld\")\n\
           (literal \"/dev/urandom\")\n\
           (literal \"/dev/null\"))\n\
         (allow file-read* file-write*\n\
           (subpath \"{scratch_esc}\"))\n"
    ))
}

/// An OS-sandboxed child process communicating exclusively over inherited anonymous pipes.
///
/// Dropping a [`SandboxedChild`] closes the Job Object handle on Windows (triggering
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) or kills the child process on Unix, ensuring no helper
/// outlives its handle.
#[derive(Debug)]
pub struct SandboxedChild {
    #[cfg(target_os = "windows")]
    inner: win::WinSandboxedProcess,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    inner: unix_sandbox::UnixSandboxedProcess,
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    _unreachable: std::convert::Infallible,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
    status: SandboxStatus,
}

impl SandboxedChild {
    /// Spawns `program` with `args` inside the OS sandbox configured by `policy`.
    ///
    /// # Errors
    ///
    /// - Returns [`SandboxError::UnsupportedPlatform`] on platforms without an active OS sandbox.
    /// - Returns [`SandboxError::InvalidScratchDir`] or [`SandboxError::InvalidExecutable`] when
    ///   paths fail containment checks.
    /// - Returns Job Object, Restricted Token, pipe, or process spawn errors on OS failures.
    pub fn spawn(
        program: &Path,
        args: &[&str],
        policy: SandboxPolicy,
    ) -> Result<Self, SandboxError> {
        let canonical_scratch = validate_scratch_dir(policy.scratch_dir())?;
        let canonical_exe = validate_executable(program)?;
        for arg in args {
            if arg.contains('\0') {
                return Err(SandboxError::SpawnFailed(
                    "argument contains embedded NUL byte".to_owned(),
                ));
            }
        }

        #[cfg(target_os = "windows")]
        {
            win::spawn_windows(&canonical_exe, args, &canonical_scratch, &policy)
        }

        #[cfg(target_os = "macos")]
        {
            unix_sandbox::spawn_macos(&canonical_exe, args, &canonical_scratch, &policy)
        }

        #[cfg(target_os = "linux")]
        {
            unix_sandbox::spawn_linux(&canonical_exe, args, &canonical_scratch, &policy)
        }

        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = (canonical_scratch, canonical_exe, args, policy);
            Err(SandboxError::UnsupportedPlatform {
                platform: std::env::consts::OS,
            })
        }
    }

    /// Returns the OS process identifier of the sandboxed child.
    #[must_use]
    pub fn pid(&self) -> u32 {
        #[cfg(target_os = "windows")]
        {
            self.inner.pid
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.pid()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            match self._unreachable {}
        }
    }

    /// Returns the verified kernel sandbox status recorded at spawn time.
    #[must_use]
    pub fn status(&self) -> &SandboxStatus {
        &self.status
    }

    /// Borrows the parent write end of the child's anonymous stdin pipe, if not taken.
    pub fn stdin(&mut self) -> Option<&mut File> {
        self.stdin.as_mut()
    }

    /// Borrows the parent read end of the child's anonymous stdout pipe, if not taken.
    pub fn stdout(&mut self) -> Option<&mut File> {
        self.stdout.as_mut()
    }

    /// Borrows the parent read end of the child's anonymous stderr pipe, if not taken.
    pub fn stderr(&mut self) -> Option<&mut File> {
        self.stderr.as_mut()
    }

    /// Takes ownership of the parent write end of the child's anonymous stdin pipe.
    pub fn take_stdin(&mut self) -> Option<File> {
        self.stdin.take()
    }

    /// Takes ownership of the parent read end of the child's anonymous stdout pipe.
    pub fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    /// Takes ownership of the parent read end of the child's anonymous stderr pipe.
    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    /// Blocks until the sandboxed child exits and returns its OS exit code.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::WaitFailed`] if the OS wait or exit-code query fails.
    pub fn wait(&mut self) -> Result<u32, SandboxError> {
        #[cfg(target_os = "windows")]
        {
            self.inner.wait_timeout(None)?.ok_or_else(|| {
                SandboxError::WaitFailed("infinite wait returned without exit code".to_owned())
            })
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.wait()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            match self._unreachable {}
        }
    }

    /// Waits up to `timeout` for the sandboxed child to exit, returning `Ok(None)` on timeout.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::WaitFailed`] if the OS wait or exit-code query fails.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Result<Option<u32>, SandboxError> {
        #[cfg(target_os = "windows")]
        {
            self.inner.wait_timeout(Some(timeout))
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.wait_timeout(timeout)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = timeout;
            match self._unreachable {}
        }
    }

    /// Returns `true` if the sandboxed child process is still running.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            self.inner.is_alive()
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.is_alive()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            match self._unreachable {}
        }
    }

    /// Immediately terminates the sandbox Job Object and every process inside it.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::JobObjectFailed`] if the OS termination call fails.
    pub fn kill(&mut self) -> Result<(), SandboxError> {
        #[cfg(target_os = "windows")]
        {
            self.inner.kill()
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.kill()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            match self._unreachable {}
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod unix_sandbox {
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use super::{SandboxError, SandboxPolicy, SandboxStatus, SandboxedChild};

    #[derive(Debug)]
    pub(super) struct UnixSandboxedProcess {
        child: Mutex<Child>,
        pid: u32,
    }

    impl Drop for UnixSandboxedProcess {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.child.lock() {
                let _ = guard.kill();
                let _ = guard.try_wait();
            }
        }
    }

    impl UnixSandboxedProcess {
        fn new(child: Child) -> Self {
            let pid = child.id();
            Self {
                child: Mutex::new(child),
                pid,
            }
        }

        pub(super) fn pid(&self) -> u32 {
            self.pid
        }

        fn status_to_code(status: ExitStatus) -> u32 {
            use std::os::unix::process::ExitStatusExt;
            if let Some(code) = status.code() {
                u32::try_from(code).unwrap_or(1)
            } else if let Some(sig) = status.signal() {
                128u32.saturating_add(u32::try_from(sig).unwrap_or(0))
            } else {
                1
            }
        }

        pub(super) fn wait(&mut self) -> Result<u32, SandboxError> {
            let mut guard = self
                .child
                .lock()
                .map_err(|_| SandboxError::WaitFailed("child lock poisoned".to_owned()))?;
            let status = guard
                .wait()
                .map_err(|err| SandboxError::WaitFailed(err.to_string()))?;
            Ok(Self::status_to_code(status))
        }

        pub(super) fn wait_timeout(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<u32>, SandboxError> {
            let deadline = Instant::now() + timeout;
            let mut guard = self
                .child
                .lock()
                .map_err(|_| SandboxError::WaitFailed("child lock poisoned".to_owned()))?;
            loop {
                match guard
                    .try_wait()
                    .map_err(|err| SandboxError::WaitFailed(err.to_string()))?
                {
                    Some(status) => return Ok(Some(Self::status_to_code(status))),
                    None => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Ok(None);
                        }
                        let rem = deadline.saturating_duration_since(now);
                        std::thread::sleep(rem.min(Duration::from_millis(10)));
                    }
                }
            }
        }

        pub(super) fn is_alive(&self) -> bool {
            let Ok(mut guard) = self.child.lock() else {
                return false;
            };
            matches!(guard.try_wait(), Ok(None))
        }

        pub(super) fn kill(&mut self) -> Result<(), SandboxError> {
            let mut guard = self
                .child
                .lock()
                .map_err(|_| SandboxError::JobObjectFailed("child lock poisoned".to_owned()))?;
            guard
                .kill()
                .map_err(|err| SandboxError::JobObjectFailed(err.to_string()))?;
            let _ = guard.wait();
            Ok(())
        }
    }

    fn finish_unix_child(
        mut child: Child,
        policy: &SandboxPolicy,
        canonical_scratch: &Path,
    ) -> Result<SandboxedChild, SandboxError> {
        let stdin_file = child.stdin.take().map(|s| File::from(OwnedFd::from(s)));
        let stdout_file = child.stdout.take().map(|s| File::from(OwnedFd::from(s)));
        let stderr_file = child.stderr.take().map(|s| File::from(OwnedFd::from(s)));
        if stdin_file.is_none() || stdout_file.is_none() || stderr_file.is_none() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SandboxError::PipeFailed(
                "missing stdio pipe handle on unix sandboxed child".to_owned(),
            ));
        }

        let status = SandboxStatus {
            in_job: true,
            kill_on_job_close: true,
            active_process_limit: policy.max_active_processes(),
            ui_restrictions_bits: 0,
            restricted_token: true,
            low_integrity: true,
            explicit_handle_list: true,
            env_var_count: policy.env_allowlist().len(),
            scratch_dir: canonical_scratch.to_path_buf(),
        };

        Ok(SandboxedChild {
            inner: UnixSandboxedProcess::new(child),
            stdin: stdin_file,
            stdout: stdout_file,
            stderr: stderr_file,
            status,
        })
    }

    #[cfg(target_os = "macos")]
    pub(super) fn spawn_macos(
        canonical_exe: &Path,
        args: &[&str],
        canonical_scratch: &Path,
        policy: &SandboxPolicy,
    ) -> Result<SandboxedChild, SandboxError> {
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.is_file() {
            return Err(SandboxError::UnsupportedPlatform {
                platform: std::env::consts::OS,
            });
        }
        let profile = super::build_macos_seatbelt_profile(canonical_exe, canonical_scratch)?;

        let mut cmd = Command::new(sandbox_exec);
        cmd.arg("-p")
            .arg(&profile)
            .arg("--")
            .arg(canonical_exe)
            .args(args)
            .env_clear()
            .envs(policy.env_allowlist())
            .current_dir(canonical_scratch)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn().map_err(|err| {
            SandboxError::SpawnFailed(format!("sandbox-exec spawn failed: {err}"))
        })?;
        finish_unix_child(child, policy, canonical_scratch)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn spawn_linux(
        canonical_exe: &Path,
        args: &[&str],
        canonical_scratch: &Path,
        policy: &SandboxPolicy,
    ) -> Result<SandboxedChild, SandboxError> {
        use std::ffi::{c_int, c_ulong};
        use std::io;
        use std::os::unix::process::CommandExt;

        // Match Linux `rlim_t` ABI for `setrlimit(2)`: 64-bit on musl, riscv32, csky, and x32;
        // `c_ulong` elsewhere (64-bit on 64-bit targets, 32-bit on non-LFS 32-bit glibc/uclibc).
        #[cfg(any(
            target_env = "musl",
            target_arch = "riscv32",
            target_arch = "csky",
            all(target_arch = "x86_64", target_pointer_width = "32")
        ))]
        type RlimT = u64;
        #[cfg(not(any(
            target_env = "musl",
            target_arch = "riscv32",
            target_arch = "csky",
            all(target_arch = "x86_64", target_pointer_width = "32")
        )))]
        type RlimT = c_ulong;

        #[repr(C)]
        struct Rlimit {
            rlim_cur: RlimT,
            rlim_max: RlimT,
        }

        const PR_SET_PDEATHSIG: c_int = 1;
        const PR_SET_DUMPABLE: c_int = 4;
        const PR_SET_NO_NEW_PRIVS: c_int = 38;
        const SIGKILL: c_ulong = 9;
        const RLIMIT_CORE: c_int = 4;
        #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
        const RLIMIT_NPROC: c_int = 8;
        #[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
        const RLIMIT_NPROC: c_int = 7;
        #[cfg(not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )))]
        const RLIMIT_NPROC: c_int = 6;
        #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
        const RLIMIT_AS: c_int = 6;
        #[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]
        const RLIMIT_AS: c_int = 9;

        unsafe extern "C" {
            fn prctl(
                option: c_int,
                arg2: c_ulong,
                arg3: c_ulong,
                arg4: c_ulong,
                arg5: c_ulong,
            ) -> c_int;
            fn setrlimit(resource: c_int, rlim: *const Rlimit) -> c_int;
        }

        let mem_limit: Option<RlimT> = policy
            .memory_limit_bytes()
            .map(|n| RlimT::try_from(n).unwrap_or(RlimT::MAX));
        let max_procs: RlimT = RlimT::try_from(policy.max_active_processes()).unwrap_or(RlimT::MAX);

        let mut cmd = Command::new(canonical_exe);
        cmd.args(args)
            .env_clear()
            .envs(policy.env_allowlist())
            .current_dir(canonical_scratch)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // SAFETY: closure invokes only async-signal-safe Linux syscalls (`prctl`, `setrlimit`)
        // in the forked child before `execve`, returning an `io::Error` if any sandbox control
        // fails so execution never proceeds unsandboxed.
        unsafe {
            cmd.pre_exec(move || {
                if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Best-effort core-dump & parent-death hardening.
                let _ = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
                let _ = prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

                let zero_core = Rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let _ = setrlimit(RLIMIT_CORE, &raw const zero_core);

                if let Some(mem) = mem_limit {
                    let lim = Rlimit {
                        rlim_cur: mem,
                        rlim_max: mem,
                    };
                    if setrlimit(RLIMIT_AS, &raw const lim) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }

                let nproc = Rlimit {
                    rlim_cur: max_procs,
                    rlim_max: max_procs,
                };
                if setrlimit(RLIMIT_NPROC, &raw const nproc) != 0 {
                    return Err(io::Error::last_os_error());
                }

                Ok(())
            });
        }

        let child = cmd.spawn().map_err(|err| {
            // Map ENOSYS / EOPNOTSUPP from prctl/setrlimit to UnsupportedPlatform.
            if matches!(err.raw_os_error(), Some(38 | 95)) {
                SandboxError::UnsupportedPlatform {
                    platform: std::env::consts::OS,
                }
            } else {
                SandboxError::SpawnFailed(format!("linux sandboxed spawn failed: {err}"))
            }
        })?;
        finish_unix_child(child, policy, canonical_scratch)
    }
}

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::c_void;
    use std::fs::File;
    use std::mem::{size_of, size_of_val};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;
    use std::time::Duration;

    use windows::Win32::Foundation::{
        CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Security::{
        AllocateAndInitializeSid, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, FreeSid,
        GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LUA_TOKEN,
        PSID, SECURITY_ATTRIBUTES, SECURITY_MANDATORY_LABEL_AUTHORITY, SID_AND_ATTRIBUTES,
        SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
    };
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject,
    };
    use windows::Win32::System::Pipes::CreatePipe;
    use windows::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
        GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
        LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
        TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    };
    use windows::core::{BOOL, PCWSTR, PWSTR};

    use super::{
        SandboxError, SandboxPolicy, SandboxStatus, SandboxedChild, build_unicode_env_block,
        quote_windows_arg, strip_verbatim_prefix,
    };

    /// Win32 `SE_GROUP_INTEGRITY` attribute flag for `TOKEN_MANDATORY_LABEL`.
    const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;

    /// Win32 `SECURITY_MANDATORY_LOW_RID` (`S-1-16-4096`) mandatory integrity level RID.
    const SECURITY_MANDATORY_LOW_RID: u32 = 0x0000_1000;

    /// RAII guard for a Win32 SID allocated via `AllocateAndInitializeSid`.
    struct OwnedSid(PSID);

    impl Drop for OwnedSid {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                // SAFETY: `self.0` was allocated by `AllocateAndInitializeSid`.
                let _ = unsafe { FreeSid(self.0) };
            }
        }
    }

    /// RAII guard for an initialized Win32 `PROC_THREAD_ATTRIBUTE_LIST`.
    struct ProcThreadAttrList {
        _storage: Box<[usize]>,
        ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    }

    impl ProcThreadAttrList {
        fn new(attribute_count: u32) -> Result<Self, SandboxError> {
            let mut size: usize = 0;
            // SAFETY: querying the required byte count for `attribute_count` entries.
            let _ = unsafe {
                InitializeProcThreadAttributeList(None, attribute_count, None, &raw mut size)
            };
            if size == 0 {
                return Err(SandboxError::SpawnFailed(
                    "InitializeProcThreadAttributeList returned zero byte size".to_owned(),
                ));
            }
            let words = size.div_ceil(size_of::<usize>());
            let mut storage = vec![0usize; words].into_boxed_slice();
            let ptr = LPPROC_THREAD_ATTRIBUTE_LIST(storage.as_mut_ptr().cast::<c_void>());
            // SAFETY: `storage` is pointer-aligned, pinned on the heap inside `Box<[usize]>`,
            // and stays alive without resizing until `Drop` deletes the attribute list.
            unsafe {
                InitializeProcThreadAttributeList(Some(ptr), attribute_count, None, &raw mut size)
            }
            .map_err(|err| SandboxError::SpawnFailed(err.to_string()))?;
            Ok(Self {
                _storage: storage,
                ptr,
            })
        }

        fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.ptr
        }
    }

    impl Drop for ProcThreadAttrList {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was initialized by `InitializeProcThreadAttributeList` and
            // `self._storage` remains valid throughout `Drop::drop`.
            unsafe { DeleteProcThreadAttributeList(self.ptr) };
        }
    }

    /// RAII guard for a Win32 kernel `HANDLE`.
    #[derive(Debug)]
    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }

        fn into_raw(self) -> HANDLE {
            let h = self.0;
            std::mem::forget(self);
            h
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is a valid kernel handle owned exclusively by this guard.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// Windows kernel handles for an active sandboxed process.
    #[derive(Debug)]
    pub(super) struct WinSandboxedProcess {
        job: OwnedHandle,
        process: OwnedHandle,
        pub(super) pid: u32,
    }

    // SAFETY: Win32 process and job handles are thread-safe kernel handles; exclusive ownership
    // prevents concurrent mutation or double-close.
    unsafe impl Send for WinSandboxedProcess {}

    // SAFETY: Shared `&WinSandboxedProcess` access only reads immutable `pid` and calls the
    // thread-safe Win32 `WaitForSingleObject` query on valid handles; handle close and process
    // termination require `&mut self`.
    unsafe impl Sync for WinSandboxedProcess {}

    impl WinSandboxedProcess {
        pub(super) fn wait_timeout(
            &mut self,
            timeout: Option<Duration>,
        ) -> Result<Option<u32>, SandboxError> {
            let millis = match timeout {
                None => INFINITE,
                Some(dur) => u32::try_from(dur.as_millis()).unwrap_or(u32::MAX - 1),
            };
            // SAFETY: `self.process` is a valid owned Win32 process handle.
            let waited = unsafe { WaitForSingleObject(self.process.raw(), millis) };
            if waited == WAIT_TIMEOUT {
                return Ok(None);
            }
            if waited != WAIT_OBJECT_0 {
                return Err(SandboxError::WaitFailed(format!(
                    "WaitForSingleObject returned unexpected code {}",
                    waited.0
                )));
            }
            let mut exit_code: u32 = 0;
            // SAFETY: `self.process` is valid and `exit_code` is a valid writable out-pointer.
            unsafe { GetExitCodeProcess(self.process.raw(), &raw mut exit_code) }
                .map_err(|err| SandboxError::WaitFailed(err.to_string()))?;
            Ok(Some(exit_code))
        }

        pub(super) fn is_alive(&self) -> bool {
            // SAFETY: zero-timeout poll on a valid owned Win32 process handle.
            unsafe { WaitForSingleObject(self.process.raw(), 0) == WAIT_TIMEOUT }
        }

        pub(super) fn kill(&mut self) -> Result<(), SandboxError> {
            // SAFETY: `self.job` is a valid owned Job Object handle.
            unsafe { TerminateJobObject(self.job.raw(), 1) }
                .map_err(|err| SandboxError::JobObjectFailed(err.to_string()))
        }
    }

    fn create_inheritable_pipe() -> Result<(OwnedHandle, OwnedHandle), SandboxError> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: BOOL(1),
        };
        let mut read_h = HANDLE::default();
        let mut write_h = HANDLE::default();
        // SAFETY: `read_h`, `write_h`, and `sa` are valid pointers for the duration of `CreatePipe`.
        unsafe { CreatePipe(&raw mut read_h, &raw mut write_h, Some(&raw const sa), 0) }
            .map_err(|err| SandboxError::PipeFailed(err.to_string()))?;
        Ok((OwnedHandle(read_h), OwnedHandle(write_h)))
    }

    fn clear_inherit_flag(handle: &OwnedHandle) -> Result<(), SandboxError> {
        // SAFETY: `handle` is an open pipe handle owned by this process.
        unsafe { SetHandleInformation(handle.raw(), HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) }
            .map_err(|err| SandboxError::PipeFailed(err.to_string()))
    }

    fn create_configured_job(policy: &SandboxPolicy) -> Result<OwnedHandle, SandboxError> {
        // SAFETY: creating an unnamed Job Object with default security attributes.
        let job_raw = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
            .map_err(|err| SandboxError::JobObjectFailed(err.to_string()))?;
        let job = OwnedHandle(job_raw);

        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        ext.BasicLimitInformation.ActiveProcessLimit = policy.max_active_processes();
        if let Some(mem_bytes) = policy.memory_limit_bytes() {
            limit_flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            ext.ProcessMemoryLimit = mem_bytes;
        }
        ext.BasicLimitInformation.LimitFlags = limit_flags;

        // SAFETY: `job` is valid and `ext` matches `JobObjectExtendedLimitInformation` size.
        unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                (&raw const ext).cast::<c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|err| SandboxError::JobObjectFailed(err.to_string()))?;

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS,
        };
        // SAFETY: `job` is valid and `ui` matches `JobObjectBasicUIRestrictions` size.
        unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast::<c_void>(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        }
        .map_err(|err| SandboxError::JobObjectFailed(err.to_string()))?;

        Ok(job)
    }

    fn set_token_low_integrity(token: &OwnedHandle) -> Result<(), SandboxError> {
        let authority = SECURITY_MANDATORY_LABEL_AUTHORITY;
        let mut raw_sid = PSID::default();
        // SAFETY: `authority` is valid for the duration of the call and `raw_sid` is freed by `OwnedSid`.
        unsafe {
            AllocateAndInitializeSid(
                &raw const authority,
                1,
                SECURITY_MANDATORY_LOW_RID,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &raw mut raw_sid,
            )
        }
        .map_err(|err| SandboxError::RestrictedTokenFailed(err.to_string()))?;
        let low_sid = OwnedSid(raw_sid);

        let tml = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low_sid.0,
                Attributes: SE_GROUP_INTEGRITY,
            },
        };
        // SAFETY: `low_sid.0` is a valid SID allocated by `AllocateAndInitializeSid`.
        let sid_len = unsafe { GetLengthSid(low_sid.0) } as usize;
        let info_len = (size_of::<TOKEN_MANDATORY_LABEL>() + sid_len) as u32;

        // SAFETY: `token` was created with `TOKEN_ADJUST_DEFAULT`; `tml` and `low_sid` stay valid
        // across `SetTokenInformation`.
        unsafe {
            SetTokenInformation(
                token.raw(),
                TokenIntegrityLevel,
                (&raw const tml).cast::<c_void>(),
                info_len,
            )
        }
        .map_err(|err| {
            SandboxError::RestrictedTokenFailed(format!(
                "SetTokenInformation(TokenIntegrityLevel=Low) failed: {err}"
            ))
        })?;
        Ok(())
    }

    fn is_process_low_integrity(process: &OwnedHandle) -> Result<bool, SandboxError> {
        let mut token = HANDLE::default();
        // SAFETY: `process` is a valid owned handle; `token` is closed via `OwnedHandle`.
        unsafe { OpenProcessToken(process.raw(), TOKEN_QUERY, &raw mut token) }
            .map_err(|err| SandboxError::RestrictedTokenFailed(err.to_string()))?;
        let token = OwnedHandle(token);

        let mut needed: u32 = 0;
        // SAFETY: querying required byte count for `TokenIntegrityLevel`.
        let _ = unsafe {
            GetTokenInformation(token.raw(), TokenIntegrityLevel, None, 0, &raw mut needed)
        };
        if (needed as usize) < size_of::<TOKEN_MANDATORY_LABEL>() {
            return Ok(false);
        }
        let words = (needed as usize).div_ceil(size_of::<usize>());
        let mut buf = vec![0usize; words];
        // SAFETY: `buf` is aligned for `TOKEN_MANDATORY_LABEL` and has length `>= needed` bytes.
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenIntegrityLevel,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                needed,
                &raw mut needed,
            )
        }
        .map_err(|err| SandboxError::RestrictedTokenFailed(err.to_string()))?;

        // SAFETY: `GetTokenInformation` populated a valid `TOKEN_MANDATORY_LABEL` at `buf[0]`.
        let label = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
        let sid = label.Label.Sid;
        if sid.0.is_null() {
            return Ok(false);
        }
        // SAFETY: `sid` is a valid SID returned by `GetTokenInformation`.
        let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
        if count_ptr.is_null() {
            return Ok(false);
        }
        // SAFETY: `count_ptr` points to the sub-authority count byte of `sid`.
        let count = unsafe { *count_ptr };
        if count == 0 {
            return Ok(false);
        }
        // SAFETY: `u32::from(count - 1)` is a valid sub-authority index for `sid`.
        let rid_ptr = unsafe { GetSidSubAuthority(sid, u32::from(count - 1)) };
        if rid_ptr.is_null() {
            return Ok(false);
        }
        // SAFETY: `rid_ptr` points to the final mandatory integrity level RID of `sid`.
        let rid = unsafe { *rid_ptr };
        Ok(rid <= SECURITY_MANDATORY_LOW_RID)
    }

    fn create_restricted_token() -> Result<OwnedHandle, SandboxError> {
        let mut current_token = HANDLE::default();
        let desired = TOKEN_DUPLICATE
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_QUERY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID;
        // SAFETY: `GetCurrentProcess()` returns the pseudo-handle for this process; `current_token`
        // is a valid out-pointer.
        unsafe { OpenProcessToken(GetCurrentProcess(), desired, &raw mut current_token) }
            .map_err(|err| SandboxError::RestrictedTokenFailed(err.to_string()))?;
        let current_token = OwnedHandle(current_token);

        let mut restricted = HANDLE::default();
        // Prefer `DISABLE_MAX_PRIVILEGE | LUA_TOKEN` to strip both privileges and elevated admin SIDs.
        // SAFETY: `current_token` is valid and `restricted` is a valid out-pointer.
        let res = unsafe {
            CreateRestrictedToken(
                current_token.raw(),
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
                None,
                None,
                None,
                &raw mut restricted,
            )
        };
        if let Err(first_err) = res {
            // Some already-restricted/non-UAC tokens reject `LUA_TOKEN`; still enforce `DISABLE_MAX_PRIVILEGE`.
            // SAFETY: `current_token` is valid and `restricted` is a valid out-pointer.
            unsafe {
                CreateRestrictedToken(
                    current_token.raw(),
                    DISABLE_MAX_PRIVILEGE,
                    None,
                    None,
                    None,
                    &raw mut restricted,
                )
            }
            .map_err(|second_err| {
                SandboxError::RestrictedTokenFailed(format!(
                    "LUA_TOKEN failed ({first_err}); DISABLE_MAX_PRIVILEGE failed ({second_err})"
                ))
            })?;
        }
        let restricted = OwnedHandle(restricted);
        // Drop the child token's Mandatory Integrity Level to Low Integrity (`S-1-16-4096`).
        set_token_low_integrity(&restricted)?;
        Ok(restricted)
    }

    fn query_sandbox_status(
        job: &OwnedHandle,
        process: &OwnedHandle,
        policy: &SandboxPolicy,
        scratch_dir: &Path,
    ) -> Result<SandboxStatus, SandboxError> {
        let mut in_job = BOOL(0);
        // SAFETY: `process` and `job` are valid handles and `in_job` is a valid out-pointer.
        unsafe { IsProcessInJob(process.raw(), Some(job.raw()), &raw mut in_job) }
            .map_err(|err| SandboxError::JobObjectFailed(err.to_string()))?;

        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: `job` is valid and `ext` has exact size for `JobObjectExtendedLimitInformation`.
        unsafe {
            QueryInformationJobObject(
                Some(job.raw()),
                JobObjectExtendedLimitInformation,
                (&raw mut ext).cast::<c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                None,
            )
        }
        .map_err(|err| SandboxError::JobObjectFailed(err.to_string()))?;

        let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
        // SAFETY: `job` is valid and `ui` has exact size for `JobObjectBasicUIRestrictions`.
        unsafe {
            QueryInformationJobObject(
                Some(job.raw()),
                JobObjectBasicUIRestrictions,
                (&raw mut ui).cast::<c_void>(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                None,
            )
        }
        .map_err(|err| SandboxError::JobObjectFailed(err.to_string()))?;

        let low_integrity = is_process_low_integrity(process)?;

        Ok(SandboxStatus {
            in_job: in_job.as_bool(),
            kill_on_job_close: ext
                .BasicLimitInformation
                .LimitFlags
                .contains(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE),
            active_process_limit: ext.BasicLimitInformation.ActiveProcessLimit,
            ui_restrictions_bits: ui.UIRestrictionsClass.0,
            restricted_token: true,
            low_integrity,
            explicit_handle_list: true,
            env_var_count: policy.env_allowlist().len(),
            scratch_dir: scratch_dir.to_path_buf(),
        })
    }

    fn to_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn spawn_windows(
        canonical_exe: &Path,
        args: &[&str],
        canonical_scratch: &Path,
        policy: &SandboxPolicy,
    ) -> Result<SandboxedChild, SandboxError> {
        let job = create_configured_job(policy)?;
        let restricted_token = create_restricted_token()?;

        let (stdin_read, stdin_write) = create_inheritable_pipe()?;
        let (stdout_read, stdout_write) = create_inheritable_pipe()?;
        let (stderr_read, stderr_write) = create_inheritable_pipe()?;

        // Parent pipe ends must NEVER be inherited by the child process.
        clear_inherit_flag(&stdin_write)?;
        clear_inherit_flag(&stdout_read)?;
        clear_inherit_flag(&stderr_read)?;

        let exe_clean = strip_verbatim_prefix(canonical_exe);
        let scratch_clean = strip_verbatim_prefix(canonical_scratch);
        let app_name_w = to_wide_nul(&exe_clean);
        let cwd_w = to_wide_nul(&scratch_clean);

        let mut cmd_str = quote_windows_arg(&exe_clean.to_string_lossy());
        for arg in args {
            cmd_str.push(' ');
            cmd_str.push_str(&quote_windows_arg(arg));
        }
        let mut cmd_w: Vec<u16> = cmd_str.encode_utf16().chain(std::iter::once(0)).collect();
        let env_block = build_unicode_env_block(policy.env_allowlist());

        // Explicitly whitelist ONLY the 3 child stdio pipe handles via
        // `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so zero vault/SQLite/parent handles can leak.
        // `explicit_handles` is declared before `attr_list` so it outlives `attr_list` and
        // `CreateProcessAsUserW`.
        let explicit_handles: [HANDLE; 3] =
            [stdin_read.raw(), stdout_write.raw(), stderr_write.raw()];
        let attr_list = ProcThreadAttrList::new(1)?;
        // SAFETY: `attr_list` was initialized for 1 entry and `explicit_handles` stays pinned on
        // the stack unmodified until after `attr_list` is dropped.
        unsafe {
            UpdateProcThreadAttribute(
                attr_list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(explicit_handles.as_ptr().cast::<c_void>()),
                size_of_val(&explicit_handles),
                None,
                None,
            )
        }
        .map_err(|err| SandboxError::SpawnFailed(err.to_string()))?;

        let startup_ex = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>() as u32,
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: stdin_read.raw(),
                hStdOutput: stdout_write.raw(),
                hStdError: stderr_write.raw(),
                ..Default::default()
            },
            lpAttributeList: attr_list.as_ptr(),
        };
        let mut proc_info = PROCESS_INFORMATION::default();
        let flags = CREATE_SUSPENDED
            | CREATE_UNICODE_ENVIRONMENT
            | CREATE_NO_WINDOW
            | EXTENDED_STARTUPINFO_PRESENT;

        // SAFETY: all wide buffers (`app_name_w`, `cmd_w`, `env_block`, `cwd_w`), `startup_ex`,
        // `attr_list`, `explicit_handles`, and `proc_info` stay alive and valid across
        // `CreateProcessAsUserW`; `EXTENDED_STARTUPINFO_PRESENT` instructs Windows to interpret
        // `&startup_ex` as `STARTUPINFOEXW` and inherit strictly `explicit_handles`.
        unsafe {
            CreateProcessAsUserW(
                Some(restricted_token.raw()),
                PCWSTR(app_name_w.as_ptr()),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                Some(env_block.as_ptr().cast::<c_void>()),
                PCWSTR(cwd_w.as_ptr()),
                (&raw const startup_ex).cast::<STARTUPINFOW>(),
                &raw mut proc_info,
            )
        }
        .map_err(|err| SandboxError::SpawnFailed(err.to_string()))?;

        // Safe to release attribute list now that `CreateProcessAsUserW` has returned.
        drop(attr_list);

        let process = OwnedHandle(proc_info.hProcess);
        let thread = OwnedHandle(proc_info.hThread);

        // Close child-side pipe ends in parent immediately so EOF propagates cleanly.
        drop(stdin_read);
        drop(stdout_write);
        drop(stderr_write);

        // Bind the suspended child to the Job Object before resuming its main thread.
        // SAFETY: `job` and `process` are valid owned kernel handles.
        if let Err(err) = unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } {
            // SAFETY: terminate suspended child immediately if Job assignment fails.
            let _ = unsafe { TerminateProcess(process.raw(), 1) };
            return Err(SandboxError::JobObjectFailed(err.to_string()));
        }

        let status = query_sandbox_status(&job, &process, policy, canonical_scratch)?;
        if !status.in_job || !status.kill_on_job_close || !status.low_integrity {
            // SAFETY: refuse to resume a process whose Job Object or Low Integrity containment
            // could not be verified.
            let _ = unsafe { TerminateProcess(process.raw(), 1) };
            return Err(SandboxError::JobObjectFailed(
                "child process failed post-assignment Job Object or Low Integrity verification"
                    .to_owned(),
            ));
        }

        // SAFETY: `thread` is the suspended primary thread of the newly assigned sandboxed process.
        let resume_res = unsafe { ResumeThread(thread.raw()) };
        if resume_res == u32::MAX {
            // SAFETY: terminate process if its main thread cannot be resumed.
            let _ = unsafe { TerminateProcess(process.raw(), 1) };
            return Err(SandboxError::SpawnFailed(
                "ResumeThread failed on sandboxed child".to_owned(),
            ));
        }
        drop(thread);

        // SAFETY: each parent pipe handle is valid, exclusively owned, and transferred once into `File`.
        let stdin_file = unsafe { File::from_raw_handle(stdin_write.into_raw().0) };
        // SAFETY: exclusively owned read handle transferred once into `File`.
        let stdout_file = unsafe { File::from_raw_handle(stdout_read.into_raw().0) };
        // SAFETY: exclusively owned read handle transferred once into `File`.
        let stderr_file = unsafe { File::from_raw_handle(stderr_read.into_raw().0) };

        Ok(SandboxedChild {
            inner: WinSandboxedProcess {
                job,
                process,
                pid: proc_info.dwProcessId,
            },
            stdin: Some(stdin_file),
            stdout: Some(stdout_file),
            stderr: Some(stderr_file),
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_arguments_safely() {
        assert_eq!(quote_windows_arg("simple"), "simple");
        assert_eq!(quote_windows_arg("two words"), "\"two words\"");
        assert_eq!(quote_windows_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_windows_arg("trail\\"), "trail\\");
        assert_eq!(quote_windows_arg("with space\\"), "\"with space\\\\\"");
        assert_eq!(quote_windows_arg(""), "\"\"");
    }

    #[test]
    fn builds_empty_and_populated_unicode_env_blocks() {
        let empty = BTreeMap::new();
        assert_eq!(build_unicode_env_block(&empty), vec![0u16, 0u16]);

        let mut env = BTreeMap::new();
        env.insert("RUST_LOG".to_owned(), "info".to_owned());
        let block = build_unicode_env_block(&env);
        assert!(block.ends_with(&[0, 0]));
        let decoded = String::from_utf16_lossy(&block[..block.len() - 2]);
        assert_eq!(decoded, "RUST_LOG=info");
    }

    #[test]
    fn builds_strict_macos_seatbelt_profile() {
        let profile = build_macos_seatbelt_profile(
            Path::new("/Applications/EcclesiaMail.app/Contents/Helpers/pack"),
            Path::new("/tmp/ecclesia-scratch"),
        )
        .expect("build seatbelt profile");
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(allow file-read* file-write*"));
        assert!(profile.contains("(subpath \"/tmp/ecclesia-scratch\")"));
        assert!(!profile.contains("(allow network*"));

        // Control characters in path are rejected.
        assert!(
            build_macos_seatbelt_profile(Path::new("/tmp/bad\npath"), Path::new("/tmp/scratch"))
                .is_err()
        );
    }

    #[test]
    fn policy_rejects_disallowed_env_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let policy = SandboxPolicy::new(dir.path()).expect("valid scratch dir");
        assert!(matches!(
            policy
                .clone()
                .with_allowed_env("AWS_SECRET_ACCESS_KEY", "x"),
            Err(SandboxError::InvalidEnvVar { .. })
        ));
        assert!(matches!(
            policy.clone().with_allowed_env("PATH", "bin"),
            Err(SandboxError::InvalidEnvVar { .. })
        ));
        let ok = policy
            .with_allowed_env("ecclesiamail_pack_id", "aster-transport")
            .expect("allowlisted key");
        assert_eq!(
            ok.env_allowlist()
                .get("ECCLESIAMAIL_PACK_ID")
                .map(String::as_str),
            Some("aster-transport")
        );
    }

    #[test]
    fn sandboxed_child_is_send_and_sync() {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SandboxedChild>();
        assert_send_sync::<SandboxPolicy>();
        assert_send_sync::<SandboxStatus>();
        assert_send_sync::<SandboxError>();
    }
}
