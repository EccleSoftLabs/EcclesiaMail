//! OS-level integration tests for `ecclesiamail-platform`:
//! - Real Windows Job Object + Restricted Token + cleared environment + scratch working directory
//! - Traversal / invalid scratch path refusal and containment verification
//! - Strict RFC 6068 `mailto:` URI parsing and header-injection refusal
//! - Native print spool PDF generation and bundled Windows icon verification

#[cfg(target_os = "windows")]
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::time::Duration;

use ecclesiamail_platform::app_icon::{EXPECTED_ICON_FRAME_SIZES, verify_icon_assets};
use ecclesiamail_platform::associations::{
    MailtoError, entries, format_mailto, icon_resource_id, parse_mailto,
};
use ecclesiamail_platform::print::PrintJob;
#[cfg(target_os = "windows")]
use ecclesiamail_platform::sandbox::SandboxedChild;
use ecclesiamail_platform::sandbox::{SandboxError, SandboxPolicy};

#[test]
fn rejects_invalid_and_traversal_scratch_paths() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Parent traversal in scratch directory is unconditionally rejected.
    let traversal = dir.path().join("child").join("..").join("escaped");
    assert!(matches!(
        SandboxPolicy::new(traversal),
        Err(SandboxError::InvalidScratchDir { .. })
    ));

    // Relative path is unconditionally rejected.
    assert!(matches!(
        SandboxPolicy::new(PathBuf::from("relative/scratch")),
        Err(SandboxError::InvalidScratchDir { .. })
    ));

    // Missing directory is rejected.
    let missing = dir.path().join("does_not_exist");
    assert!(matches!(
        SandboxPolicy::new(missing),
        Err(SandboxError::InvalidScratchDir { .. })
    ));

    // File (not directory) is rejected.
    let file_path = dir.path().join("not_a_dir.txt");
    std::fs::write(&file_path, b"hello").expect("write file");
    assert!(matches!(
        SandboxPolicy::new(file_path),
        Err(SandboxError::InvalidScratchDir { .. })
    ));

    // Path resolution inside valid scratch dir blocks `..` and absolute escapes.
    let policy = SandboxPolicy::new(dir.path()).expect("valid scratch dir");
    assert!(matches!(
        policy.resolve_sandbox_path(Path::new("../outside.txt")),
        Err(SandboxError::PathEscapesSandbox { .. })
    ));
    assert!(matches!(
        policy.resolve_sandbox_path(Path::new("sub/../../outside.txt")),
        Err(SandboxError::PathEscapesSandbox { .. })
    ));
    let safe_file = policy
        .resolve_sandbox_path(Path::new("cache/state.json"))
        .expect("safe relative path inside scratch");
    assert!(safe_file.starts_with(policy.scratch_dir()));
}

#[test]
fn parses_rfc6068_mailto_and_blocks_header_injection() {
    let parsed = parse_mailto(
        "MAILTO:team+ops@ecclesiamail.org,lead@ecclesiamail.org?cc=audit@ecclesiamail.org&bcc=archive@ecclesiamail.org&subject=Release%20Checklist%20%231&body=Step%201%0AStep%202&in-reply-to=%3Cabc123%40ecclesiamail.org%3E",
    )
    .expect("valid RFC 6068 mailto");

    assert_eq!(
        parsed.to,
        vec!["team+ops@ecclesiamail.org", "lead@ecclesiamail.org"]
    );
    assert_eq!(parsed.cc, vec!["audit@ecclesiamail.org"]);
    assert_eq!(parsed.bcc, vec!["archive@ecclesiamail.org"]);
    assert_eq!(parsed.subject.as_deref(), Some("Release Checklist #1"));
    assert_eq!(parsed.body.as_deref(), Some("Step 1\nStep 2"));
    assert_eq!(
        parsed.in_reply_to.as_deref(),
        Some("<abc123@ecclesiamail.org>")
    );

    // Roundtrip formatting preserves all fields.
    let formatted = format_mailto(&parsed);
    assert_eq!(parse_mailto(&formatted).expect("roundtrip"), parsed);

    // Non-mailto scheme rejected.
    assert!(matches!(
        parse_mailto("https://example.org"),
        Err(MailtoError::InvalidScheme)
    ));

    // CRLF header injection in subject rejected.
    assert!(matches!(
        parse_mailto("mailto:user@example.org?subject=Ok%0D%0ABcc:%20attacker@evil.test"),
        Err(MailtoError::ControlCharacter { .. })
    ));

    // Malformed address rejected.
    assert!(matches!(
        parse_mailto("mailto:not-an-email"),
        Err(MailtoError::InvalidEmailAddress(_))
    ));
}

#[test]
fn registry_entries_and_bundled_icons_match_resource_ids() {
    assert_eq!(icon_resource_id("mailto"), 1);
    assert_eq!(icon_resource_id(".eml"), 2);
    assert_eq!(icon_resource_id(".mbox"), 3);
    assert_eq!(icon_resource_id(".ics"), 4);

    let exe = Path::new("ecclesiamail.exe");
    let reg = entries(exe);
    assert!(reg.iter().any(|e| {
        e.key == r"Software\Classes\EcclesiaMail.Mailto\DefaultIcon"
            && e.value == "\"ecclesiamail.exe\",-1"
    }));
    assert!(reg.iter().any(|e| {
        e.key == r"Software\Classes\EcclesiaMail.EML\DefaultIcon"
            && e.value == "\"ecclesiamail.exe\",-2"
    }));
    assert!(reg.iter().any(|e| {
        e.key == r"Software\Classes\EcclesiaMail.MBOX\DefaultIcon"
            && e.value == "\"ecclesiamail.exe\",-3"
    }));
    assert!(reg.iter().any(|e| {
        e.key == r"Software\Classes\EcclesiaMail.ICS\DefaultIcon"
            && e.value == "\"ecclesiamail.exe\",-4"
    }));
    assert!(reg.iter().any(|e| {
        e.key == r"Software\RegisteredApplications"
            && e.name.as_deref() == Some("EcclesiaMail")
            && e.value == r"Software\Clients\Mail\EcclesiaMail\Capabilities"
    }));
    assert!(reg.iter().any(|e| {
        e.key == r"Software\Clients\Mail\EcclesiaMail\Capabilities\URLAssociations"
            && e.name.as_deref() == Some("mailto")
            && e.value == "EcclesiaMail.Mailto"
    }));
    assert!(reg.iter().any(|e| {
        e.key == r"Software\Clients\Mail\EcclesiaMail\Capabilities\FileAssociations"
            && e.name.as_deref() == Some(".eml")
            && e.value == "EcclesiaMail.EML"
    }));
    assert!(reg.iter().any(|e| {
        e.key == r"Software\Clients\Mail\EcclesiaMail\Capabilities\FileAssociations"
            && e.name.as_deref() == Some(".mbox")
            && e.value == "EcclesiaMail.MBOX"
    }));
    assert!(reg.iter().any(|e| {
        e.key == r"Software\Clients\Mail\EcclesiaMail\Capabilities\FileAssociations"
            && e.name.as_deref() == Some(".ics")
            && e.value == "EcclesiaMail.ICS"
    }));

    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf();
    let icons = verify_icon_assets(&workspace_root).expect("all 4 icon assets valid");
    assert_eq!(icons.len(), 4);
    for asset in icons {
        assert_eq!(asset.frame_sizes, EXPECTED_ICON_FRAME_SIZES);
    }
}

#[test]
fn spools_email_print_job_to_pdf_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("message.pdf");
    let job = PrintJob::html(
        "Board Minutes",
        "<h2>Board Minutes</h2><p>Approved unanimously.</p>",
    );
    let written = job.spool_to_pdf_file(&dest).expect("spool pdf");
    let bytes = std::fs::read(written).expect("read pdf");
    assert!(bytes.starts_with(b"%PDF-1.4\n"));
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("Board Minutes"));
    assert!(text.contains("Approved unanimously."));
}

#[cfg(target_os = "windows")]
#[test]
fn windows_sandbox_enforces_job_object_restricted_token_and_empty_env() {
    use windows::Win32::System::JobObjects::{
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };

    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot env var on Windows");
    let cmd_exe = PathBuf::from(system_root).join("System32").join("cmd.exe");
    assert!(cmd_exe.is_file(), "cmd.exe must exist under SystemRoot");

    // Put a distinctive secret in the parent environment to verify the sandbox strips it.
    let secret_var_name = "ECCLESIAMAIL_SANDBOX_PARENT_SECRET_PROBE";
    // SAFETY: test-local env var set before spawning child to assert env isolation.
    unsafe {
        std::env::set_var(secret_var_name, "TOP_SECRET_MUST_NOT_LEAK");
    }

    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let policy = SandboxPolicy::new(scratch.path())
        .expect("valid scratch policy")
        .with_max_active_processes(1);

    let mut child = SandboxedChild::spawn(&cmd_exe, &["/C", "cd && set"], policy)
        .expect("spawn sandboxed cmd.exe");

    let status = child.status().clone();
    assert!(status.in_job, "child must be bound to Job Object");
    assert!(
        status.kill_on_job_close,
        "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE must be active"
    );
    assert_eq!(status.active_process_limit, 1);
    assert!(status.restricted_token, "restricted token must be active");
    assert!(
        status.low_integrity,
        "child token must be lowered to Low Integrity (S-1-16-4096)"
    );
    assert!(
        status.explicit_handle_list,
        "child process must use PROC_THREAD_ATTRIBUTE_HANDLE_LIST"
    );
    assert_eq!(status.env_var_count, 0, "default env allowlist is empty");

    let required_ui_bits = (JOB_OBJECT_UILIMIT_HANDLES
        | JOB_OBJECT_UILIMIT_DESKTOP
        | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
        | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
        | JOB_OBJECT_UILIMIT_READCLIPBOARD)
        .0;
    assert_eq!(
        status.ui_restrictions_bits & required_ui_bits,
        required_ui_bits,
        "all required Win32 UI restriction bits must be enabled"
    );

    // Close stdin so cmd.exe completes cleanly, then read stdout pipe.
    drop(child.take_stdin());
    let mut stdout_buf = String::new();
    child
        .take_stdout()
        .expect("stdout pipe")
        .read_to_string(&mut stdout_buf)
        .expect("read stdout");

    let exit_code = child
        .wait_timeout(Duration::from_secs(10))
        .expect("wait_timeout")
        .expect("child exited within timeout");
    assert_eq!(exit_code, 0, "cmd.exe exited cleanly; stdout={stdout_buf}");

    // Verify parent secret environment variable did NOT leak into the sandboxed child.
    assert!(
        !stdout_buf.contains("TOP_SECRET_MUST_NOT_LEAK"),
        "parent secret leaked into sandboxed child environment: {stdout_buf}"
    );
    assert!(
        !stdout_buf.contains(secret_var_name),
        "parent secret var name leaked into sandboxed child environment: {stdout_buf}"
    );

    // Verify child working directory was pinned to the isolated scratch directory.
    let expected_leaf = scratch
        .path()
        .file_name()
        .expect("scratch leaf")
        .to_string_lossy()
        .to_ascii_lowercase();
    assert!(
        stdout_buf.to_ascii_lowercase().contains(&expected_leaf),
        "expected child cwd to be inside `{expected_leaf}`, got: {stdout_buf}"
    );
}

#[cfg(target_os = "windows")]
#[test]
fn windows_sandbox_blocks_grandchild_spawn_when_active_process_limit_is_one() {
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot env var on Windows");
    let cmd_exe = PathBuf::from(system_root).join("System32").join("cmd.exe");
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let policy = SandboxPolicy::new(scratch.path())
        .expect("valid scratch policy")
        .with_max_active_processes(1);

    // Attempting to launch a nested `cmd.exe` inside a 1-process Job Object must fail.
    let mut child = SandboxedChild::spawn(
        &cmd_exe,
        &["/C", "cmd.exe /C echo GRANDCHILD_ESCAPED"],
        policy,
    )
    .expect("spawn outer cmd.exe");

    drop(child.take_stdin());
    let mut stdout_buf = String::new();
    child
        .take_stdout()
        .expect("stdout")
        .read_to_string(&mut stdout_buf)
        .expect("read stdout");
    let _ = child.wait_timeout(Duration::from_secs(10));

    assert!(
        !stdout_buf.contains("GRANDCHILD_ESCAPED"),
        "Job Object active process limit=1 must prevent grandchild execution; got: {stdout_buf}"
    );
}

#[cfg(target_os = "windows")]
#[test]
fn windows_sandbox_low_integrity_blocks_medium_write_and_prevents_handle_leakage() {
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};

    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot env var on Windows");
    let cmd_exe = PathBuf::from(system_root).join("System32").join("cmd.exe");
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let vault_dir = tempfile::tempdir().expect("simulated medium-integrity vault dir");
    let vault_target = vault_dir.path().join("vault_probe.txt");

    // 1. Verify Low Integrity child CANNOT write into a Medium Integrity vault directory.
    let policy = SandboxPolicy::new(scratch.path())
        .expect("valid scratch policy")
        .with_max_active_processes(1);
    let write_cmd = format!("echo PWNED > \"{}\"", vault_target.display());
    let mut writer_child = SandboxedChild::spawn(&cmd_exe, &["/C", &write_cmd], policy)
        .expect("spawn low-integrity writer probe");
    assert!(writer_child.status().low_integrity);
    drop(writer_child.take_stdin());
    let exit_code = writer_child
        .wait_timeout(Duration::from_secs(10))
        .expect("wait_timeout")
        .expect("writer probe exited");
    assert_ne!(
        exit_code, 0,
        "Low Integrity child must fail to write to Medium Integrity vault folder"
    );
    assert!(
        !vault_target.exists(),
        "Low Integrity child must not create files in Medium Integrity vault folder"
    );

    // 2. Verify an inheritable handle open in the parent process is NOT leaked into the child
    //    because PROC_THREAD_ATTRIBUTE_HANDLE_LIST whitelists only stdin/stdout/stderr.
    let leak_probe_path = vault_dir.path().join("unleaked_secret.db");
    let leak_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&leak_probe_path)
        .expect("create parent handle");
    // Deliberately mark this parent file handle as inheritable to simulate a leaked vault handle.
    // SAFETY: `leak_file` is an open Win32 file handle owned by this test.
    unsafe {
        SetHandleInformation(
            HANDLE(leak_file.as_raw_handle()),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAG_INHERIT,
        )
        .expect("mark parent handle inheritable");
    }

    let policy2 = SandboxPolicy::new(scratch.path())
        .expect("valid scratch policy")
        .with_max_active_processes(1);
    // Spawn a child that stays alive waiting for stdin EOF.
    let mut blocker_child = SandboxedChild::spawn(&cmd_exe, &["/C", "set /p dummy="], policy2)
        .expect("spawn waiting child");
    assert!(blocker_child.status().explicit_handle_list);
    assert!(blocker_child.is_alive());

    // Close ONLY the parent's handle while the child is still running. If the child had inherited
    // `leak_file`, Windows would refuse `remove_file` with ERROR_SHARING_VIOLATION (32)!
    drop(leak_file);
    std::fs::remove_file(&leak_probe_path)
        .expect("parent file must be deletable while child runs (proving zero handle leakage)");

    let _ = blocker_child.kill();
    let _ = blocker_child.wait_timeout(Duration::from_secs(5));
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
#[test]
fn unsupported_platform_refuses_unsandboxed_execution() {
    let dir = tempfile::tempdir().expect("tempdir");
    let policy = SandboxPolicy::new(dir.path()).expect("valid policy");
    let exe = std::env::current_exe().expect("current exe");
    assert!(matches!(
        SandboxedChild::spawn(&exe, &[], policy),
        Err(SandboxError::UnsupportedPlatform { .. })
    ));
}
