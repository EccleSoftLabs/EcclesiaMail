# EcclesiaMail macOS Packaging

This directory contains the macOS bundle manifest (`Info.plist`), master icons (`ecclesiamail-512.png`, `ecclesiamail-1024.png`), and the disk image builder (`build-dmg.sh`) for EcclesiaMail.

## Prerequisites

- macOS 14.0+ with Xcode Command Line Tools (`sips`, `iconutil`, `plutil`, `codesign`, `hdiutil`)
- Rust stable toolchain matching root `rust-toolchain.toml`

## Building a Release Disk Image

1. Compile the release desktop binary:
   ```bash
   cargo build --release -p ecclesiamail-app
   ```
2. Package `EcclesiaMail.app` and a compressed UDZO `.dmg` (enforces the `<= 20 MB` core budget):
   ```bash
   ./platforms/macos/build-dmg.sh --release 1
   ```
   Output filename format:
   `dist/EcclesiaMail-vYY-MM-DD.N-vSEMVER-macos-<arch>.dmg`

## Code Signing and Notarization

For public distribution outside local testing, pass your Developer ID certificate and `notarytool` keychain profile:

```bash
./platforms/macos/build-dmg.sh \
  --release 1 \
  --sign-identity "Developer ID Application: EccleSoft Labs (TEAMID)" \
  --notary-profile "ECCLESIAMAIL_NOTARY"
```

When `--sign-identity` is omitted, `build-dmg.sh` applies an ad-hoc signature (`codesign --sign -`) suitable for local verification.

## Universal Binaries (Apple Silicon + Intel)

To ship a single universal binary, compile both targets and combine them with `lipo` before running `build-dmg.sh`:

```bash
cargo build --release --target aarch64-apple-darwin -p ecclesiamail-app
cargo build --release --target x86_64-apple-darwin -p ecclesiamail-app
lipo -create \
  target/aarch64-apple-darwin/release/ecclesiamail \
  target/x86_64-apple-darwin/release/ecclesiamail \
  -output target/release/ecclesiamail-universal
./platforms/macos/build-dmg.sh --release 1 --arch universal --exe target/release/ecclesiamail-universal
```

## Protocol and File Associations

`Info.plist` registers EcclesiaMail as a handler for:
- `mailto:` URLs (`CFBundleURLTypes`)
- `.eml` (`public.email-message`, `message/rfc822`)
- `.mbox` (`com.ecclesiamail.mbox`, `application/mbox`)
- `.ics` (`com.apple.ical.ics`, `text/calendar`)

Users can select EcclesiaMail as their default email reader inside macOS Mail preferences or via Launch Services.
