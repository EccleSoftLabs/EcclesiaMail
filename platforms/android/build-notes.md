# EcclesiaMail Android Packaging and Build Notes

This directory contains the Android manifest (`AndroidManifest.xml`), launcher icon master (`ic_launcher-512.png`), localized string resources (`res/values/strings.xml`, `res/values-ar/strings.xml`), backup exclusion policy (`res/xml/data_extraction_rules.xml`), and scoped `FileProvider` paths (`res/xml/file_paths.xml`) for EcclesiaMail (`com.ecclesiamail.app`).

## Toolchain Prerequisites

- Android SDK API 35 (compileSdk 35, targetSdk 35, minSdk 26)
- Android NDK r27+ with Rust targets installed:
  - `aarch64-linux-android` (`arm64-v8a`)
  - `armv7-linux-androideabi` (`armeabi-v7a`)
  - `x86_64-linux-android` (`x86_64`, emulator verification)
- NSH CLI (`nsh build android --release`)

## Icon Density Slicing

Slice `platforms/android/ic_launcher-512.png` into the standard Android mipmap densities (and adaptive foreground layer) during Gradle resource assembly:

- `mipmap-mdpi`: 48x48
- `mipmap-hdpi`: 72x72
- `mipmap-xhdpi`: 96x96
- `mipmap-xxhdpi`: 144x144
- `mipmap-xxxhdpi`: 192x192

## Security and Vault Configuration

- `android:allowBackup="false"` and `android:fullBackupContent="false"` are mandatory so encrypted SQLCipher vault databases, Tantivy index blocks, and OAuth tokens are never uploaded to external cloud backups.
- `android:usesCleartextTraffic="false"` enforces TLS 1.3 / HTTPS for all remote protocol endpoints.
- Hardware key sealing uses Android Keystore (preferring StrongBox where available) with biometric unlock (`USE_BIOMETRIC`).
- Attachment previews use `androidx.core.content.FileProvider` (`${applicationId}.fileprovider`) backed by an ephemeral cache directory wiped immediately after external handoff.

## Default Email Client and Intents

`AndroidManifest.xml` declares:
- `CATEGORY_APP_EMAIL` on `MainActivity` so EcclesiaMail appears under Android Default Apps > Mail.
- `ACTION_SENDTO` and `ACTION_VIEW` filters for the `mailto:` URI scheme.
- `ACTION_SEND` and `ACTION_SEND_MULTIPLE` for Android Share Sheet integration.
- `ACTION_VIEW` for `message/rfc822` (`.eml`), `application/mbox` (`.mbox`), and `text/calendar` (`.ics`).
- `android:supportsRtl="true"` for full English and Arabic RTL layout parity.

## Release Packaging and Size Budget

- Target ABI splits (`arm64-v8a` primary APK and Play App Bundle `.aab`) must keep the core single-ABI installer `<= 20 MB`.
- Optional `.expack` packs (local language models and isolated transport helpers) remain external to the core APK/AAB.
- Release artifact naming: `EcclesiaMail-vYY-MM-DD.N-vSEMVER-android-arm64.apk`.
