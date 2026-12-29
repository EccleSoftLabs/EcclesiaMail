//! Embeds Windows application icons (`RT_GROUP_ICON 1` default Carrier Dove and `11..=14`
//! optional v4 bird variants), filetype icons (`2` = `.eml`, `3` = `.mbox`, `4` = `.ics`),
//! `RT_VERSION` (`VS_VERSION_INFO`), and `RT_MANIFEST` (PerMonitorV2 DPI awareness, UTF-8 code
//! page, long paths, Windows 10/11 compatibility) into `ecclesiamail.exe` as standard binary
//! Win32 `.res` resources without requiring an external `rc.exe`.

use std::path::PathBuf;
use std::{env, fs, process};

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
const RT_MANIFEST: u16 = 24;
/// `MOVEABLE | PURE | DISCARDABLE`, matching `rc.exe`.
const ICON_FLAGS: u16 = 0x1030;
/// `MOVEABLE | PURE`, matching `rc.exe` for version and manifest resources.
const STATIC_FLAGS: u16 = 0x0030;

/// Deterministic `(RT_GROUP_ICON id, relative path under platforms/windows/)` mapping.
///
/// Resource IDs `1..=4` stay fixed for Windows shell/MSI compatibility; optional selectable
/// v4 bird icons occupy `11..=14` matching `ecclesiamail_core::AppIconStyle::resource_id`.
const WINDOWS_ICONS: &[(u16, &str)] = &[
    (1, "ecclesiamail.ico"),
    (2, "filetypes/eml.ico"),
    (3, "filetypes/mbox.ico"),
    (4, "filetypes/ics.ico"),
    (11, "app_icons/app-icon-02-barn-swallow.ico"),
    (12, "app_icons/app-icon-03-peace-dove.ico"),
    (13, "app_icons/app-icon-04-eastern-bluebird.ico"),
    (14, "app_icons/app-icon-05-golden-oriole.ico"),
];

const WINDOWS_MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="EccleSoftLabs.EcclesiaMail" version="0.1.0.0" processorArchitecture="*"/>
  <description>EcclesiaMail - Sovereign local-first email, calendar, and contacts</description>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
    </windowsSettings>
  </application>
</assembly>
"#;

fn main() {
    if let Err(err) = run() {
        eprintln!("cargo:warning=ecclesiamail-app build.rs: {err}");
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .map_err(|e| format!("CARGO_MANIFEST_DIR not set: {e}"))?;
    let platforms_win = manifest_dir.join("../../platforms/windows");

    // Re-run whenever icon files, parent directories, or package version change.
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed={}", platforms_win.display());
    println!(
        "cargo:rerun-if-changed={}",
        platforms_win.join("app_icons").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        platforms_win.join("filetypes").display()
    );
    for &(_, rel) in WINDOWS_ICONS {
        println!(
            "cargo:rerun-if-changed={}",
            platforms_win.join(rel).display()
        );
    }

    let windows_msvc = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if !windows_msvc {
        return Ok(());
    }

    let mut groups: Vec<(u16, Vec<u8>)> = Vec::with_capacity(WINDOWS_ICONS.len());
    for &(group_id, rel) in WINDOWS_ICONS {
        let path = platforms_win.join(rel);
        let bytes =
            fs::read(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        groups.push((group_id, bytes));
    }

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_owned());
    let (maj, min, pat) = parse_semver(&pkg_version);
    let version_info = build_vs_version_info(maj, min, pat, 0, &pkg_version);
    let manifest = WINDOWS_MANIFEST_XML.replace("0.1.0.0", &format!("{maj}.{min}.{pat}.0"));

    let out_dir = env::var("OUT_DIR")
        .map(PathBuf::from)
        .map_err(|e| format!("OUT_DIR not set: {e}"))?;
    let res_path = out_dir.join("ecclesiamail.res");
    let res_bytes = resource_file(&groups, &version_info, manifest.as_bytes())?;
    fs::write(&res_path, res_bytes)
        .map_err(|e| format!("failed writing {}: {e}", res_path.display()))?;
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
    Ok(())
}

fn parse_semver(ver: &str) -> (u16, u16, u16) {
    let base = ver.split('-').next().unwrap_or(ver);
    let mut parts = base.split('.');
    let maj = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let min = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
    let pat = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (maj, min, pat)
}

/// Encodes icons, `VS_VERSION_INFO`, and `RT_MANIFEST` into one 32-bit `.res` binary file.
fn resource_file(
    groups: &[(u16, Vec<u8>)],
    version_info: &[u8],
    manifest_xml: &[u8],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    // Standard empty header record required at the start of every 32-bit `.res` file.
    record(&mut out, 0, 0, 0, &[])?;

    let mut next_icon_id: u16 = 1;
    for (group_id, ico) in groups {
        if ico.len() < 6 {
            return Err(format!("icon group {group_id} is shorter than 6 bytes"));
        }
        let reserved = read_u16(ico, 0)?;
        let kind = read_u16(ico, 2)?;
        if reserved != 0 || kind != 1 {
            return Err(format!("icon group {group_id} is not a valid .ico file"));
        }
        let count = read_u16(ico, 4)?;
        let mut group = Vec::with_capacity(6 + 14 * usize::from(count));
        group.extend_from_slice(&[0, 0, 1, 0]);
        group.extend_from_slice(&count.to_le_bytes());

        for i in 0..count {
            let entry = 6 + 16 * usize::from(i);
            if entry + 16 > ico.len() {
                return Err(format!("icon group {group_id} entry {i} out of bounds"));
            }
            let size = read_u32(ico, entry + 8)? as usize;
            let offset = read_u32(ico, entry + 12)? as usize;
            let end = offset
                .checked_add(size)
                .ok_or_else(|| format!("icon group {group_id} frame offset overflow"))?;
            let frame = ico
                .get(offset..end)
                .ok_or_else(|| format!("icon group {group_id} frame {i} truncated"))?;

            let id = next_icon_id;
            next_icon_id = next_icon_id
                .checked_add(1)
                .ok_or_else(|| "icon resource id overflow".to_owned())?;
            record(&mut out, RT_ICON, id, ICON_FLAGS, frame)?;
            group.extend_from_slice(&ico[entry..entry + 12]);
            group.extend_from_slice(&id.to_le_bytes());
        }
        record(&mut out, RT_GROUP_ICON, *group_id, ICON_FLAGS, &group)?;
    }

    // RT_VERSION (id = 1) for MSI File table versioning and Windows Explorer Details metadata.
    record(&mut out, RT_VERSION, 1, STATIC_FLAGS, version_info)?;
    // RT_MANIFEST (id = 1, CREATEPROCESS_MANIFEST_RESOURCE_ID) for PerMonitorV2 DPI & UTF-8.
    record(&mut out, RT_MANIFEST, 1, STATIC_FLAGS, manifest_xml)?;
    Ok(out)
}

/// Encodes a standard Win32 `VS_VERSIONINFO` binary block (UTF-16LE, 4-byte aligned nodes).
fn build_vs_version_info(maj: u16, min: u16, pat: u16, build: u16, ver_str: &str) -> Vec<u8> {
    let ver_quad = format!("{maj}.{min}.{pat}.{build}");
    let mut fixed = Vec::with_capacity(52);
    fixed.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
    fixed.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
    let ver_ms = (u32::from(maj) << 16) | u32::from(min);
    let ver_ls = (u32::from(pat) << 16) | u32::from(build);
    fixed.extend_from_slice(&ver_ms.to_le_bytes()); // dwFileVersionMS
    fixed.extend_from_slice(&ver_ls.to_le_bytes()); // dwFileVersionLS
    fixed.extend_from_slice(&ver_ms.to_le_bytes()); // dwProductVersionMS
    fixed.extend_from_slice(&ver_ls.to_le_bytes()); // dwProductVersionLS
    fixed.extend_from_slice(&0x0000_003Fu32.to_le_bytes()); // dwFileFlagsMask
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileFlags
    fixed.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // dwFileOS (VOS_NT_WINDOWS32)
    fixed.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // dwFileType (VFT_APP)
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileSubtype
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateMS
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateLS

    let string_entries: [(&str, &str); 8] = [
        ("CompanyName", "EccleSoftLabs"),
        (
            "FileDescription",
            "EcclesiaMail - Sovereign Local-First Mail",
        ),
        ("FileVersion", &ver_quad),
        ("InternalName", "ecclesiamail"),
        ("LegalCopyright", "Copyright (C) EccleSoftLabs"),
        ("OriginalFilename", "ecclesiamail.exe"),
        ("ProductName", "EcclesiaMail"),
        ("ProductVersion", ver_str),
    ];

    let mut string_table_children = Vec::new();
    for (k, v) in string_entries {
        let mut val_u16 = Vec::new();
        for unit in v.encode_utf16().chain(std::iter::once(0u16)) {
            val_u16.extend_from_slice(&unit.to_le_bytes());
        }
        let w_val_len = (val_u16.len() / 2) as u16;
        append_version_node(&mut string_table_children, k, 1, w_val_len, &val_u16, &[]);
    }

    let mut string_table = Vec::new();
    append_version_node(
        &mut string_table,
        "040904B0",
        1,
        0,
        &[],
        &string_table_children,
    );

    let mut string_file_info = Vec::new();
    append_version_node(
        &mut string_file_info,
        "StringFileInfo",
        1,
        0,
        &[],
        &string_table,
    );

    let translation: [u8; 4] = [0x09, 0x04, 0xB0, 0x04]; // English US (0x0409) + Unicode (0x04B0)
    let mut var_node = Vec::new();
    append_version_node(
        &mut var_node,
        "Translation",
        0,
        translation.len() as u16,
        &translation,
        &[],
    );

    let mut var_file_info = Vec::new();
    append_version_node(&mut var_file_info, "VarFileInfo", 1, 0, &[], &var_node);

    let mut children = Vec::new();
    children.extend_from_slice(&string_file_info);
    pad4(&mut children);
    children.extend_from_slice(&var_file_info);

    let mut root = Vec::new();
    append_version_node(
        &mut root,
        "VS_VERSION_INFO",
        0,
        fixed.len() as u16,
        &fixed,
        &children,
    );
    root
}

fn append_version_node(
    out: &mut Vec<u8>,
    key: &str,
    w_type: u16,
    w_value_len: u16,
    value: &[u8],
    children: &[u8],
) {
    pad4(out);
    let start = out.len();
    out.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    out.extend_from_slice(&w_value_len.to_le_bytes());
    out.extend_from_slice(&w_type.to_le_bytes());
    for unit in key.encode_utf16().chain(std::iter::once(0u16)) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    if !value.is_empty() {
        pad4(out);
        out.extend_from_slice(value);
    }
    if !children.is_empty() {
        pad4(out);
        out.extend_from_slice(children);
    }
    let total = (out.len() - start) as u16;
    out[start..start + 2].copy_from_slice(&total.to_le_bytes());
}

fn pad4(buf: &mut Vec<u8>) {
    let padded = buf.len().next_multiple_of(4);
    buf.resize(padded, 0);
}

fn read_u16(data: &[u8], at: usize) -> Result<u16, String> {
    let slice = data
        .get(at..at + 2)
        .ok_or_else(|| format!("unexpected EOF reading u16 at {at}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], at: usize) -> Result<u32, String> {
    let slice = data
        .get(at..at + 4)
        .ok_or_else(|| format!("unexpected EOF reading u32 at {at}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Appends one language-neutral 32-bit resource record padded to a 4-byte boundary.
fn record(out: &mut Vec<u8>, kind: u16, name: u16, flags: u16, data: &[u8]) -> Result<(), String> {
    let ordinal = |v: u16| [0xff, 0xff, v.to_le_bytes()[0], v.to_le_bytes()[1]];
    let size = u32::try_from(data.len()).map_err(|_| "resource payload exceeds 4 GB".to_owned())?;
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    out.extend_from_slice(&ordinal(kind));
    out.extend_from_slice(&ordinal(name));
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
    Ok(())
}
