# Vendored Dependencies

EcclesiaMail resolves its Rust dependencies directly from crates.io via semver ranges locked in `Cargo.lock` and audited by `deny.toml`.

If an upstream dependency ever requires a temporary local patch before a crates.io release, place the unmodified upstream source tree under `vendor/<crate>/`, track each change as a numbered `01-*.patch` file alongside it, and document the upstream version and license here and in `THIRD_PARTY_NOTICES.md`.
