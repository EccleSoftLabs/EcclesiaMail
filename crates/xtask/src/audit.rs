//! Forensic public-hygiene scanner and EN/AR locale parity validator.
//!
//! Implemented strictly on Rust `std` so `cargo xtask audit` and `cargo xtask verify` require zero
//! external dependencies. Blocked terms are stored as FNV-1a 64-bit hashes so no third-party
//! trademarks or private internal strings ever appear in public source files.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A single hygiene or parity finding reported by the scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    /// Logical location (file path, `.gitignore`, or git commit SHA).
    pub(crate) location: String,
    /// Human-readable description of the violation.
    pub(crate) message: String,
}

impl Finding {
    fn new(location: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            location: location.into(),
            message: message.into(),
        }
    }
}

/// FNV-1a 64-bit hash over ASCII-lowercased UTF-8 bytes.
pub(crate) fn fnv1a_lower(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        let b = byte.to_ascii_lowercase();
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Hashed unambiguous single-word tokens disallowed in public files and commits.
const BLOCKED_TOKEN_HASHES: &[u64] = &[
    0x4f39_d6a9_b552_d312,
    0x58a6_131f_4b95_80ac,
    0x2391_9480_3edf_98f7,
    0x2524_b426_1996_11b3,
    0xd4c8_0b5a_1bd0_7e8e,
    0x2ffb_778d_fae5_4384,
    0xbdbe_953a_f520_d27d,
    0xf365_0eef_4ec8_1c5e,
    0x85cd_c9f9_bb9e_52ea,
    0x04dc_2554_6038_2976,
    0x7f7a_7547_86a6_64b8,
    0xa113_d274_5d70_6ce3,
    0xd7a3_9d06_da8e_8b9d,
    0xacca_cb51_3f64_113b,
    0x4712_ffbe_2762_677c,
    0xded0_138a_edcb_deb8,
    0xb2ea_a072_ef50_550d,
    0xff03_8b2b_66b8_1376,
    0x0a50_f366_efa6_693b,
    0xf910_b547_23d9_1328,
    0xcbb0_e668_406a_32c0,
    0x59b6_159b_d030_fa45,
    0x4ccb_bfc8_70e5_efed,
    0xcf06_299d_a0df_f783,
    0x4db5_866f_8dd9_c23c,
    0x0511_06c3_9bde_77d8,
    0xd160_366e_c53e_9213,
];

/// Hashed two-word phrases disallowed in public files and commits.
const BLOCKED_BIGRAM_HASHES: &[u64] = &[
    0x5f5f_297d_1b35_c1a3,
    0x6d3b_6a77_9093_0844,
    0xbaa6_5890_31f5_e836,
    0x1033_ad01_661f_982e,
    0xb367_2dc8_1cff_2d46,
    0x35af_2902_481b_a43d,
    0x2b2d_0d35_517f_e3fb,
    0x2980_e50d_20e2_57c9,
    0x6fe1_b62e_8ca0_5db9,
    0x004b_05cc_ecf3_c892,
];

/// Hashed path segments disallowed in tracked files and inside `.gitignore`.
const BLOCKED_PATH_SEGMENT_HASHES: &[u64] = &[
    0xa189_0d1d_793a_b043,
    0x6fa7_e40e_f141_e62a,
    0xfc2e_de63_f2fa_693b,
    0xb156_89ab_f130_e5fa,
    0x2bb8_d68d_6513_089b,
    0x0270_7155_d9dc_9c40,
    0xead2_1f24_9db9_d39a,
    0x9b17_35a7_bd23_e596,
    0x5256_d332_291f_9972,
    0xc87f_13fe_f346_d3ba,
    0xb338_1242_e5e4_a77d,
    0xd6fa_1beb_571a_2e2f,
    0x5867_9e9e_2490_0c3a,
    0x2530_c70a_47aa_c3c4,
    0x2980_e50d_20e2_57c9,
    0x6fe1_b62e_8ca0_5db9,
    0x004b_05cc_ecf3_c892,
    0x85cd_c9f9_bb9e_52ea,
];

/// Token hashes permitted only inside `crates/ai/` user-facing BYOK API client adapters.
const AI_ADAPTER_EXEMPT_HASHES: &[u64] = &[
    0xd4c8_0b5a_1bd0_7e8e,
    0x2524_b426_1996_11b3,
    0x8a1b_8f4a_0a91_3503,
    0x2391_9480_3edf_98f7,
];

/// Token hashes permitted only in `THIRD_PARTY_NOTICES.md` for factual open-source attribution.
const NOTICES_EXEMPT_HASHES: &[u64] = &[0xff03_8b2b_66b8_1376];

/// RFC 8032 section 7.1 test public key hex prefix (must never appear in shipping code).
const RFC8032_TEST_PUBKEY_HEX: &str = "d75a980182b10ab7d54bfed3c964073a";

/// File extensions skipped when scanning text contents.
const BINARY_EXTENSIONS: &[&str] = &[
    "ico", "png", "jpg", "jpeg", "gif", "webp", "bmp", "ttf", "otf", "woff", "woff2", "pdf", "zip",
    "gz", "zst", "exe", "dll", "msi", "res", "lib", "o", "a", "so", "dylib", "wasm", "cab", "bin",
    "dat",
];

/// Runs the complete public-hygiene forensic audit and EN/AR locale parity check.
pub(crate) fn run_full_audit(root: &Path) -> Result<AuditSummary, Vec<Finding>> {
    let mut findings = Vec::new();

    // 1. Validate `.gitignore` contains only generic build/tooling entries.
    let gitignore_path = root.join(".gitignore");
    match fs::read_to_string(&gitignore_path) {
        Ok(content) => findings.extend(scan_gitignore(&content)),
        Err(err) => findings.push(Finding::new(
            ".gitignore",
            format!("unable to read .gitignore: {err}"),
        )),
    }

    // 2. Enumerate public candidate paths (tracked + non-ignored untracked files).
    let files = match collect_public_files(root) {
        Ok(list) => list,
        Err(err) => {
            findings.push(Finding::new("<repo>", err));
            return Err(findings);
        }
    };

    let mut scanned_files = 0usize;
    for rel in &files {
        let rel_norm = rel.replace('\\', "/");
        findings.extend(scan_public_path(&rel_norm));

        if should_skip_content_scan(&rel_norm) {
            continue;
        }
        let full = root.join(rel);
        let Ok(bytes) = fs::read(&full) else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        scanned_files += 1;
        findings.extend(scan_text_content(&rel_norm, &text, false));
    }

    // 3. Scan git commit messages if `HEAD` exists.
    let scanned_commits = scan_git_commits(root, &mut findings);

    // 4. Enforce EN/AR locale key and placeholder parity.
    let locale_keys = match check_locale_parity(root) {
        Ok(count) => count,
        Err(mut locale_findings) => {
            findings.append(&mut locale_findings);
            0
        }
    };

    // 5. Enforce release manifest and Windows ProgID/Capabilities parity invariants.
    findings.extend(check_release_invariants(root));

    if findings.is_empty() {
        Ok(AuditSummary {
            scanned_files,
            scanned_commits,
            locale_keys,
        })
    } else {
        Err(findings)
    }
}

/// Summary statistics from a clean forensic audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuditSummary {
    /// Number of UTF-8 public files scanned.
    pub(crate) scanned_files: usize,
    /// Number of git commits scanned.
    pub(crate) scanned_commits: usize,
    /// Number of verified EN/AR locale keys.
    pub(crate) locale_keys: usize,
}

/// Verifies release-gate manifest and Windows association parity invariants:
/// - `app/nsh.json` declares `"dialog"` whenever `crates/app/src` uses `WindowKind::Dialog`.
/// - `crates/platform/src/associations.rs` and `platforms/windows/build-msi.ps1` agree verbatim on
///   canonical ProgIDs and `Software\Clients\Mail\EcclesiaMail\Capabilities`.
pub(crate) fn check_release_invariants(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();

    let nsh_path = root.join("app").join("nsh.json");
    let app_src = root.join("crates").join("app").join("src");
    let app_uses_dialog = dir_contains_needle(&app_src, "WindowKind::Dialog");
    match fs::read_to_string(&nsh_path) {
        Ok(nsh_raw) => findings.extend(validate_nsh_window_kinds(&nsh_raw, app_uses_dialog)),
        Err(err) => findings.push(Finding::new("app/nsh.json", format!("read failed: {err}"))),
    }

    let assoc_path = root
        .join("crates")
        .join("platform")
        .join("src")
        .join("associations.rs");
    let msi_path = root.join("platforms").join("windows").join("build-msi.ps1");
    if assoc_path.is_file() && msi_path.is_file() {
        match (
            fs::read_to_string(&assoc_path),
            fs::read_to_string(&msi_path),
        ) {
            (Ok(assoc_raw), Ok(msi_raw)) => {
                findings.extend(validate_windows_association_parity(&assoc_raw, &msi_raw));
            }
            (Err(err), _) => findings.push(Finding::new(
                "crates/platform/src/associations.rs",
                format!("read failed: {err}"),
            )),
            (_, Err(err)) => findings.push(Finding::new(
                "platforms/windows/build-msi.ps1",
                format!("read failed: {err}"),
            )),
        }
    }

    findings
}

/// Pure validator verifying `app/nsh.json` declares required window kinds (`"normal"`, and
/// `"dialog"` whenever `app_uses_dialog` is `true`).
pub(crate) fn validate_nsh_window_kinds(nsh_json: &str, app_uses_dialog: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(kinds_pos) = nsh_json.find("\"kinds\"") else {
        findings.push(Finding::new(
            "app/nsh.json",
            "missing capabilities.windows.kinds array",
        ));
        return findings;
    };
    let rest = &nsh_json[kinds_pos..];
    let Some(arr_start) = rest.find('[') else {
        findings.push(Finding::new(
            "app/nsh.json",
            "malformed capabilities.windows.kinds array",
        ));
        return findings;
    };
    let Some(arr_end) = rest[arr_start..].find(']') else {
        findings.push(Finding::new(
            "app/nsh.json",
            "unterminated capabilities.windows.kinds array",
        ));
        return findings;
    };
    let kinds_slice = &rest[arr_start..=arr_start + arr_end];
    if !kinds_slice.contains("\"normal\"") {
        findings.push(Finding::new(
            "app/nsh.json",
            "capabilities.windows.kinds must include \"normal\"",
        ));
    }
    if app_uses_dialog && !kinds_slice.contains("\"dialog\"") {
        findings.push(Finding::new(
            "app/nsh.json",
            "crates/app uses WindowKind::Dialog but app/nsh.json omits \"dialog\" in capabilities.windows.kinds",
        ));
    }
    findings
}

/// Pure validator verifying verbatim ProgID and Windows Mail Capabilities parity between
/// `crates/platform/src/associations.rs` and `platforms/windows/build-msi.ps1`.
pub(crate) fn validate_windows_association_parity(
    assoc_rs: &str,
    build_msi_ps1: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let required_prog_ids = [
        "EcclesiaMail.Mailto",
        "EcclesiaMail.EML",
        "EcclesiaMail.MBOX",
        "EcclesiaMail.ICS",
    ];
    let mail_caps = r"Software\Clients\Mail\EcclesiaMail\Capabilities";
    let reg_apps = r"Software\RegisteredApplications";

    for prog_id in required_prog_ids {
        if !assoc_rs.contains(prog_id) {
            findings.push(Finding::new(
                "crates/platform/src/associations.rs",
                format!("missing canonical ProgID `{prog_id}` matching build-msi.ps1"),
            ));
        }
        if !build_msi_ps1.contains(prog_id) {
            findings.push(Finding::new(
                "platforms/windows/build-msi.ps1",
                format!("missing canonical ProgID `{prog_id}` matching associations.rs"),
            ));
        }
    }

    if !assoc_rs.contains(mail_caps) {
        findings.push(Finding::new(
            "crates/platform/src/associations.rs",
            format!("missing canonical capabilities key `{mail_caps}`"),
        ));
    }
    if !build_msi_ps1.contains(r"Software\Clients\Mail\EcclesiaMail")
        || !build_msi_ps1.contains(r"$mailClientRoot\Capabilities")
    {
        findings.push(Finding::new(
            "platforms/windows/build-msi.ps1",
            format!("missing canonical capabilities key `{mail_caps}`"),
        ));
    }
    if !assoc_rs.contains(reg_apps) {
        findings.push(Finding::new(
            "crates/platform/src/associations.rs",
            format!("missing `{reg_apps}` registration"),
        ));
    }
    if !build_msi_ps1.contains(reg_apps) {
        findings.push(Finding::new(
            "platforms/windows/build-msi.ps1",
            format!("missing `{reg_apps}` registration"),
        ));
    }

    findings
}

fn dir_contains_needle(dir: &Path, needle: &str) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if dir_contains_needle(&path, needle) {
                return true;
            }
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(text) = fs::read_to_string(&path)
            && text.contains(needle)
        {
            return true;
        }
    }
    false
}

/// Validates that `app/locales/en.json` and `app/locales/ar.json` have zero key or placeholder diffs.
pub(crate) fn check_locale_parity(root: &Path) -> Result<usize, Vec<Finding>> {
    let en_path = root.join("app").join("locales").join("en.json");
    let ar_path = root.join("app").join("locales").join("ar.json");

    let en_raw = fs::read_to_string(&en_path).map_err(|e| {
        vec![Finding::new(
            "app/locales/en.json",
            format!("read failed: {e}"),
        )]
    })?;
    let ar_raw = fs::read_to_string(&ar_path).map_err(|e| {
        vec![Finding::new(
            "app/locales/ar.json",
            format!("read failed: {e}"),
        )]
    })?;

    validate_locale_pair(&en_raw, &ar_raw)
}

/// Pure validator for two JSON string-map locale files (`en.json` vs `ar.json`).
pub(crate) fn validate_locale_pair(en_raw: &str, ar_raw: &str) -> Result<usize, Vec<Finding>> {
    let mut findings = Vec::new();
    for (name, raw) in [
        ("app/locales/en.json", en_raw),
        ("app/locales/ar.json", ar_raw),
    ] {
        if raw.contains('\u{2014}') {
            findings.push(Finding::new(name, "contains forbidden U+2014 em dash"));
        }
        if raw.contains('\u{00B7}') {
            findings.push(Finding::new(name, "contains forbidden U+00B7 centred dot"));
        }
    }

    let en_map = match parse_json_string_map(en_raw) {
        Ok(map) => map,
        Err(err) => {
            findings.push(Finding::new("app/locales/en.json", err));
            return Err(findings);
        }
    };
    let ar_map = match parse_json_string_map(ar_raw) {
        Ok(map) => map,
        Err(err) => {
            findings.push(Finding::new("app/locales/ar.json", err));
            return Err(findings);
        }
    };

    for (key, en_val) in &en_map {
        if en_val.trim().is_empty() {
            findings.push(Finding::new(
                "app/locales/en.json",
                format!("key `{key}` has empty value"),
            ));
        }
        match ar_map.get(key) {
            None => findings.push(Finding::new(
                "app/locales/ar.json",
                format!("missing translation key `{key}`"),
            )),
            Some(ar_val) => {
                if ar_val.trim().is_empty() {
                    findings.push(Finding::new(
                        "app/locales/ar.json",
                        format!("key `{key}` has empty value"),
                    ));
                }
                let en_args = extract_placeholders(en_val);
                let ar_args = extract_placeholders(ar_val);
                if en_args != ar_args {
                    findings.push(Finding::new(
                        "app/locales/ar.json",
                        format!("placeholder mismatch for `{key}`: en={en_args:?}, ar={ar_args:?}"),
                    ));
                }
            }
        }
    }

    for key in ar_map.keys() {
        if !en_map.contains_key(key) {
            findings.push(Finding::new(
                "app/locales/ar.json",
                format!("extra key `{key}` not present in en.json"),
            ));
        }
    }

    if findings.is_empty() {
        Ok(en_map.len())
    } else {
        Err(findings)
    }
}

/// Scans `.gitignore` entries to ensure private/AI folders are never listed there.
pub(crate) fn scan_gitignore(content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cleaned = line.trim_matches('/').trim_matches('*').trim_matches('/');
        for segment in cleaned.split('/') {
            let seg = segment.trim();
            if seg.is_empty() || seg == ".nsh" {
                // `.nsh/` is an allowed generic NSH build-cache ignore.
                continue;
            }
            if BLOCKED_PATH_SEGMENT_HASHES.contains(&fnv1a_lower(seg)) {
                findings.push(Finding::new(
                    format!(".gitignore:{}", idx + 1),
                    format!("private or excluded path entry must live in .git/info/exclude, not .gitignore: `{line}`"),
                ));
            }
        }
    }
    findings
}

/// Checks whether a public repository path contains any disallowed directory or filename segment.
pub(crate) fn scan_public_path(rel_path: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for segment in rel_path.split('/') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        if BLOCKED_PATH_SEGMENT_HASHES.contains(&fnv1a_lower(seg)) {
            findings.push(Finding::new(
                rel_path,
                format!("disallowed private or generated path segment `{seg}`"),
            ));
        }
    }
    findings
}

/// Scans UTF-8 source, docs, or commit text for forbidden characters, paths, trailers, and tokens.
pub(crate) fn scan_text_content(location: &str, text: &str, is_commit_msg: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let is_ai_crate = location.starts_with("crates/ai/");
    let is_notices = location == "THIRD_PARTY_NOTICES.md";
    let is_test_file = location.contains("/tests/")
        || location.starts_with("tests/")
        || location == "crates/xtask/src/audit.rs";

    for (line_idx, line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let loc = if is_commit_msg {
            location.to_owned()
        } else {
            format!("{location}:{line_no}")
        };

        if line.contains('\u{2014}') {
            findings.push(Finding::new(&loc, "forbidden U+2014 em dash"));
        }
        if line.contains('\u{00B7}') {
            findings.push(Finding::new(&loc, "forbidden U+00B7 centred dot"));
        }
        if contains_co_authored_by(line) {
            findings.push(Finding::new(&loc, "forbidden Co-Authored-By trailer"));
        }
        if contains_hardcoded_local_path(line) {
            findings.push(Finding::new(&loc, "hardcoded local workstation path"));
        }
        if !is_test_file
            && !is_commit_msg
            && line.to_ascii_lowercase().contains(RFC8032_TEST_PUBKEY_HEX)
        {
            findings.push(Finding::new(
                &loc,
                "RFC 8032 test verifying key must not appear outside tests",
            ));
        }

        let words = tokenize_words(line);
        for word in &words {
            let h = fnv1a_lower(word);
            if BLOCKED_TOKEN_HASHES.contains(&h) {
                if is_ai_crate && AI_ADAPTER_EXEMPT_HASHES.contains(&h) {
                    continue;
                }
                if is_notices && NOTICES_EXEMPT_HASHES.contains(&h) {
                    continue;
                }
                findings.push(Finding::new(
                    &loc,
                    "disallowed internal, competitor, or attribution term",
                ));
                break;
            }
        }

        // Preserve dotted reverse-DNS identifiers (e.g. `com.apple.mail.managed`) as single
        // tokens when checking two-word phrases so standard payload types do not false-positive.
        let phrase_tokens = tokenize_phrase_words(line);
        for pair in phrase_tokens.windows(2) {
            let bigram = format!("{} {}", pair[0], pair[1]);
            if BLOCKED_BIGRAM_HASHES.contains(&fnv1a_lower(&bigram)) {
                findings.push(Finding::new(
                    &loc,
                    "disallowed internal or third-party phrase",
                ));
                break;
            }
        }
    }

    findings
}

fn should_skip_content_scan(rel_norm: &str) -> bool {
    if rel_norm == "Cargo.lock" || rel_norm == "LICENSE" {
        return true;
    }
    if rel_norm.starts_with("tests/fuzz/regressions/") || rel_norm.starts_with("tests/corpus/") {
        return true;
    }
    if let Some(ext) = Path::new(rel_norm).extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if BINARY_EXTENSIONS.contains(&lower.as_str()) {
            return true;
        }
    }
    false
}

fn contains_co_authored_by(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let needle = ["co", "authored", "by:"].join("-");
    lower.contains(&needle)
}

/// Detects hardcoded Windows drive-root user/dev paths and POSIX personal home directories.
fn contains_hardcoded_local_path(line: &str) -> bool {
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        // Drive-letter path followed by `users` or `dev` directory separator.
        if i + 6 < bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
        {
            let rest = &line[i + 3..];
            let rest_lower = rest.to_ascii_lowercase();
            if rest_lower.starts_with("users\\")
                || rest_lower.starts_with("users/")
                || rest_lower.starts_with("dev\\")
                || rest_lower.starts_with("dev/")
            {
                return true;
            }
        }
        // POSIX personal home path: `/Users/<user>/` (not preceded by `://` URL scheme char).
        if bytes[i] == b'/' && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let rest = &line[i..];
            if let Some(after) = rest
                .strip_prefix("/Users/")
                .or_else(|| rest.strip_prefix("/home/"))
            {
                let seg_end = after
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.')
                    .unwrap_or(after.len());
                if seg_end > 0 && after.as_bytes().get(seg_end) == Some(&b'/') {
                    return true;
                }
            }
        }
    }
    false
}

/// Splits `line` into lowercase alphanumeric words for single-token checks.
fn tokenize_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    for ch in line.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Splits `line` into lowercase tokens while keeping `.` inside reverse-DNS identifiers intact.
fn tokenize_phrase_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = line.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        let is_inner_dot = ch == '.'
            && idx > 0
            && idx + 1 < chars.len()
            && chars[idx - 1].is_alphanumeric()
            && chars[idx + 1].is_alphanumeric();
        if ch.is_alphanumeric() || is_inner_dot {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn collect_public_files(root: &Path) -> Result<Vec<String>, String> {
    if root.join(".git").exists() {
        let output = Command::new("git")
            .current_dir(root)
            .args([
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
            ])
            .output()
            .map_err(|e| format!("failed to run git ls-files: {e}"))?;
        if output.status.success() {
            let mut paths = Vec::new();
            for chunk in output.stdout.split(|&b| b == 0) {
                if chunk.is_empty() {
                    continue;
                }
                let s = String::from_utf8_lossy(chunk).into_owned();
                if root.join(&s).is_file() {
                    paths.push(s);
                }
            }
            paths.sort();
            paths.dedup();
            return Ok(paths);
        }
    }

    // Fallback directory walk when git is unavailable.
    let mut paths = Vec::new();
    walk_dir(root, root, &mut paths)?;
    paths.sort();
    Ok(paths)
}

fn walk_dir(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path: PathBuf = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" || name_str == "target" || name_str == "dist" {
            continue;
        }
        if path.is_dir() {
            walk_dir(root, &path, out)?;
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

fn scan_git_commits(root: &Path, findings: &mut Vec<Finding>) -> usize {
    if !root.join(".git").exists() {
        return 0;
    }
    let has_head = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_head {
        return 0;
    }
    let Ok(output) = Command::new("git")
        .current_dir(root)
        .args(["log", "--format=%H%x1f%B%x1e"])
        .output()
    else {
        return 0;
    };
    if !output.status.success() {
        return 0;
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let mut count = 0usize;
    for record in raw.split('\x1e') {
        let trimmed = record.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((sha, body)) = trimmed.split_once('\x1f') else {
            continue;
        };
        count += 1;
        let short_sha = &sha[..sha.len().min(12)];
        findings.extend(scan_text_content(
            &format!("commit {short_sha}"),
            body,
            true,
        ));
    }
    count
}

fn extract_placeholders(value: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find("%{") {
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            args.push(after[..end].to_owned());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    args.sort();
    args
}

/// Minimal zero-dependency parser for flat JSON objects mapping string keys to string values.
pub(crate) fn parse_json_string_map(input: &str) -> Result<BTreeMap<String, String>, String> {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    skip_ws(bytes, &mut idx);
    expect_byte(bytes, &mut idx, b'{')?;
    skip_ws(bytes, &mut idx);

    let mut map = BTreeMap::new();
    if bytes.get(idx) == Some(&b'}') {
        idx += 1;
        skip_ws(bytes, &mut idx);
        if idx != bytes.len() {
            return Err("trailing characters after JSON object".to_owned());
        }
        return Ok(map);
    }

    loop {
        skip_ws(bytes, &mut idx);
        let key = parse_json_string(input, &mut idx)?;
        skip_ws(bytes, &mut idx);
        expect_byte(bytes, &mut idx, b':')?;
        skip_ws(bytes, &mut idx);
        let val = parse_json_string(input, &mut idx)?;
        if map.insert(key.clone(), val).is_some() {
            return Err(format!("duplicate JSON key `{key}`"));
        }
        skip_ws(bytes, &mut idx);
        match bytes.get(idx) {
            Some(b',') => {
                idx += 1;
            }
            Some(b'}') => {
                idx += 1;
                break;
            }
            Some(other) => {
                return Err(format!(
                    "expected ',' or '}}' at byte {idx}, found '{}'",
                    *other as char
                ));
            }
            None => return Err("unexpected EOF inside JSON object".to_owned()),
        }
    }

    skip_ws(bytes, &mut idx);
    if idx != bytes.len() {
        return Err("trailing characters after JSON object".to_owned());
    }
    Ok(map)
}

fn skip_ws(bytes: &[u8], idx: &mut usize) {
    while let Some(&b) = bytes.get(*idx) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *idx += 1;
        } else {
            break;
        }
    }
}

fn expect_byte(bytes: &[u8], idx: &mut usize, expected: u8) -> Result<(), String> {
    match bytes.get(*idx) {
        Some(&b) if b == expected => {
            *idx += 1;
            Ok(())
        }
        Some(&other) => Err(format!(
            "expected '{}' at byte {idx}, found '{}'",
            expected as char, other as char
        )),
        None => Err(format!("expected '{}' at EOF", expected as char)),
    }
}

fn parse_json_string(input: &str, idx: &mut usize) -> Result<String, String> {
    let bytes = input.as_bytes();
    expect_byte(bytes, idx, b'"')?;
    let mut out = String::new();
    while *idx < bytes.len() {
        let rest = &input[*idx..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        *idx += ch.len_utf8();
        match ch {
            '"' => return Ok(out),
            '\\' => {
                let esc = input[*idx..]
                    .chars()
                    .next()
                    .ok_or_else(|| "unterminated JSON escape".to_owned())?;
                *idx += esc.len_utf8();
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex = input
                            .get(*idx..*idx + 4)
                            .ok_or_else(|| "truncated \\u escape".to_owned())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid hex escape \\u{hex}"))?;
                        *idx += 4;
                        let decoded = char::from_u32(code)
                            .ok_or_else(|| format!("invalid Unicode scalar U+{code:04X}"))?;
                        out.push(decoded);
                    }
                    other => return Err(format!("unknown JSON escape \\{other}")),
                }
            }
            c if (c as u32) < 0x20 => {
                return Err(format!("unescaped control character U+{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    Err("unterminated JSON string".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_text_passes_forensic_scan() {
        let sample = "EcclesiaMail supports JMAP, IMAP4rev2, and Oblivious HTTP.\n";
        assert!(scan_text_content("README.md", sample, false).is_empty());
    }

    #[test]
    fn detects_forbidden_unicode_punctuation() {
        let with_em_dash = format!("Title {} subtitle", '\u{2014}');
        let with_mid_dot = format!("Alpha {} Beta", '\u{00B7}');
        assert_eq!(
            scan_text_content("README.md", &with_em_dash, false).len(),
            1
        );
        assert_eq!(
            scan_text_content("README.md", &with_mid_dot, false).len(),
            1
        );
    }

    #[test]
    fn detects_hardcoded_local_paths() {
        let win_user = format!("let p = \"{}:\\{}\\alice\\mail\";", 'C', "Users");
        let win_dev = format!("path = \"{}:\\{}\\repo\"", 'C', "dev");
        let mac_home = format!("let p = \"/{}/{}/mail\";", "Users", "alice");
        assert!(!scan_text_content("src/lib.rs", &win_user, false).is_empty());
        assert!(!scan_text_content("Cargo.toml", &win_dev, false).is_empty());
        assert!(!scan_text_content("src/lib.rs", &mac_home, false).is_empty());
        // Valid URL paths must not trigger false positives.
        assert!(
            scan_text_content("src/lib.rs", "https://example.com/users/profile", false).is_empty()
        );
    }

    #[test]
    fn detects_co_authored_by_trailer() {
        let msg = format!(
            "Add feature\n\n{}-{}-By: Example <a@b.test>",
            "Co", "Authored"
        );
        assert!(!scan_text_content("commit abc123", &msg, true).is_empty());
    }

    #[test]
    fn detects_blocked_token_and_bigram_hashes() {
        let legacy = format!("{}{}", "Excellent", "Mail");
        assert!(!scan_text_content("README.md", &legacy, false).is_empty());

        let tail = "notes";
        let head = "dev";
        let private_ref = format!("See {head} {tail} for details");
        assert!(!scan_text_content("README.md", &private_ref, false).is_empty());

        let disallowed_ui_word = format!("{}{}", "chr", "ome");
        let ui_comment = format!("/// Window {disallowed_ui_word} bar styling");
        assert!(!scan_text_content("crates/app/src/ui/controls.rs", &ui_comment, false).is_empty());

        // Standard reverse-DNS payload identifiers must not trigger prose bigram matches.
        assert!(
            scan_text_content(
                "crates/protocols/src/discovery.rs",
                "Extracts com.apple.mail.managed payload from profile",
                false
            )
            .is_empty()
        );
    }

    #[test]
    fn gitignore_rejects_private_paths_and_accepts_generic_ignores() {
        let clean = "/target/\n/dist/\n.nsh/\n__pycache__/\n**/.cargo-ok\n";
        assert!(scan_gitignore(clean).is_empty());

        let tail = "notes";
        let head = "dev";
        let leaked = format!("/target/\n/{head} {tail}/\n");
        assert_eq!(scan_gitignore(&leaked).len(), 1);
    }

    #[test]
    fn public_path_scanner_rejects_generated_and_private_paths() {
        assert!(scan_public_path("crates/app/src/lib.rs").is_empty());
        assert!(!scan_public_path("app/.nsh/types/index.d.ts").is_empty());
        let private_doc = format!("{}.md", "AGENTS");
        assert!(!scan_public_path(&private_doc).is_empty());
    }

    #[test]
    fn locale_parity_detects_missing_extra_duplicate_and_placeholder_diffs() {
        let en = r#"{"a": "Hello %{name}", "b": "Done"}"#;
        let ar_ok = r#"{"a": "مرحبًا %{name}", "b": "تم"}"#;
        assert_eq!(validate_locale_pair(en, ar_ok), Ok(2));

        let ar_missing = r#"{"a": "مرحبًا %{name}"}"#;
        assert!(validate_locale_pair(en, ar_missing).is_err());

        let ar_extra = r#"{"a": "مرحبًا %{name}", "b": "تم", "c": "إضافي"}"#;
        assert!(validate_locale_pair(en, ar_extra).is_err());

        let ar_bad_arg = r#"{"a": "مرحبًا %{user}", "b": "تم"}"#;
        assert!(validate_locale_pair(en, ar_bad_arg).is_err());

        let ar_dup = r#"{"a": "1", "a": "2", "b": "تم"}"#;
        assert!(validate_locale_pair(en, ar_dup).is_err());
    }

    #[test]
    fn release_invariants_validate_nsh_window_kinds_and_windows_progid_parity() {
        let nsh_ok = r#"{"capabilities":{"windows":{"kinds":["normal","dialog"]}}}"#;
        assert!(validate_nsh_window_kinds(nsh_ok, true).is_empty());

        let nsh_missing_dialog = r#"{"capabilities":{"windows":{"kinds":["normal"]}}}"#;
        assert_eq!(validate_nsh_window_kinds(nsh_missing_dialog, true).len(), 1);
        assert!(validate_nsh_window_kinds(nsh_missing_dialog, false).is_empty());

        let assoc_ok = r#"
            const MAILTO: &str = "EcclesiaMail.Mailto";
            const EML: &str = "EcclesiaMail.EML";
            const MBOX: &str = "EcclesiaMail.MBOX";
            const ICS: &str = "EcclesiaMail.ICS";
            const CAPS: &str = r"Software\Clients\Mail\EcclesiaMail\Capabilities";
            const REG: &str = r"Software\RegisteredApplications";
        "#;
        let msi_ok = r#"
            $mailClientRoot = 'Software\Clients\Mail\EcclesiaMail'
            $mailClientCaps = "$mailClientRoot\Capabilities"
            'Software\RegisteredApplications'
            'EcclesiaMail.Mailto' 'EcclesiaMail.EML' 'EcclesiaMail.MBOX' 'EcclesiaMail.ICS'
        "#;
        assert!(validate_windows_association_parity(assoc_ok, msi_ok).is_empty());

        let assoc_drifted = assoc_ok.replace("EcclesiaMail.Mailto", "EcclesiaMail.mailto");
        assert_eq!(
            validate_windows_association_parity(&assoc_drifted, msi_ok).len(),
            1
        );
    }
}
