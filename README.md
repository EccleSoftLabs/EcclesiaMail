# EcclesiaMail

A fast, sovereign, local-first native email, calendar, and contacts workspace written in Rust.

## Highlights

- **Pure-Rust native interface:** Built on [Native Shell (NSH)](https://nsh.dev) native OS views (Win32 + Direct2D on Windows, AppKit on macOS, GTK 4 on Linux) with zero embedded WebViews and zero JavaScript UI runtime.
- **Sovereign local-first vault:** OS-protected key storage (Windows DPAPI, macOS Keychain, Linux Secret Service) with Recovery Key wrap, encrypted local SQLite storage with multi-label deduplication, AES-256-CTR encrypted Tantivy full-text search, and XChaCha20-Poly1305 attachment/image blob storage.
- **Zero-tracking email rendering:** Pure-Rust HTML5 and CSS sanitization, on-demand Oblivious HTTP (RFC 9458) blind image retrieval (plus optional direct HTTPS loading with metadata stripping), memory-safe pixel transcoding, perceptual OKLab dark mode with QR/barcode protection, and an Editorial Reader mode.
- **Universal provider compatibility:** Automatic 5-tier account discovery supporting JMAP, IMAP4rev2 (IDLE, CONDSTORE/QRESYNC), Gmail REST, Microsoft Graph, Exchange EWS/EAS, POP3, CalDAV, CardDAV, and localhost Proton Mail Bridge / Aster Bridge plus experimental direct protocol connectors, alongside signed out-of-process `.expack` packs.
- **Studio workspace design:** 17 calibrated OKLCH themes tested automatically for WCAG contrast, keyboard-first Rapid Triage, Stream Tabs, Sender Gate, `Cmd+K` / `Ctrl+K` command palette, full English and RTL Arabic localization, and lossless `.mbox` / `.eml` portability.

## Repository Layout

```text
EcclesiaMail/
├── .cargo/                 # Workspace cargo aliases (`cargo xtask`)
├── app/                    # NSH manifest, EN/AR locales, and 17 OKLCH themes
├── crates/                 # Flat single-purpose Rust workspace crates
│   ├── ai/                 # Consent-gated local classifiers and optional AI adapters
│   ├── app/                # Pure-Rust NSH desktop and mobile shell (`ecclesiamail`)
│   ├── cli/                # Portability CLI (`ecclesiamail-cli`) and MCP server (`ecclesiamail-mcp`)
│   ├── core/               # Domain models, JWZ+DSU threading, rules, RFC 5322 linter
│   ├── crypto/             # Hardware enclave, Argon2id, OpenPGP/S/MIME, ML-KEM-1024
│   ├── packs/              # Compiled-key Ed25519 `.expack` verifier and IPC loader
│   ├── platform/           # OS associations, Job-Object sandbox, printing, and icons
│   ├── protocols/          # 5-tier discovery, JMAP, IMAP, Gmail, Graph/EWS/EAS, POP3, Proton Direct
│   ├── renderer/           # 5-layer privacy shield, OHTTP client, Table-to-NSH Grid, OKLab
│   ├── store/              # Encrypted SQLite dual-writer pool, encrypted Tantivy, BlobStore
│   ├── sync/               # 3-stage hydration, jittered pre-cache, reconciler, CalDAV/CardDAV
│   └── xtask/              # Zero-dependency verification, audit, packaging, and budget CLI
├── platforms/              # Platform packaging, icons, and installers
├── tests/                  # Corpus, fuzz regression seeds, golden fixtures, and budgets
└── vendor/                 # Vendored sources and patch series (when needed)
```

## Building and Testing

### Prerequisites

- Rust toolchain pinned in `rust-toolchain.toml` (Edition 2024)
- Native C compiler toolchain (MSVC on Windows, Clang/GCC on macOS/Linux)
- `cargo-deny` for dependency license and advisory verification

### Common Commands

```powershell
# Run workspace formatting, lints, tests, dependency audit, locale parity, and hygiene checks
cargo xtask verify

# Run the standalone public-hygiene and locale parity audit
cargo xtask audit

# Run the desktop application
cargo run -p ecclesiamail-app

# Build the release desktop executable
cargo build --release -p ecclesiamail-app

# Build and validate a Windows MSI installer
cargo xtask dist --release 1
cargo xtask test-msi
```

## License and Third-Party Software

EcclesiaMail is licensed under the GNU Affero General Public License v3.0 ([LICENSE](LICENSE)). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [vendor/README.md](vendor/README.md) for upstream libraries and license notices.
