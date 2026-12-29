# Third-Party Notices

EcclesiaMail incorporates and links against open-source software components. All direct and transitive Rust crate dependencies are locked in `Cargo.lock` and audited via `deny.toml` (`cargo deny check`).

## Core Open-Source Libraries and Protocols

| Component | License | Purpose |
| --- | --- | --- |
| **Native Shell (`nsh-core`, `nsh-base`, `nsh-engine`, `nsh-platform-*`, `nsh-testing`, `nsh-updater`, `nsh-ui`)** | Apache-2.0 | Native cross-platform UI engine, official styled component library, in-app updater, and OS view backends |
| **Kubai Icons (`kubai-icons`, `kubai-icons-nsh`)** | MIT | Default animated vector UI icon packs (Line, Duotone, Layered) for Native Shell |
| **SQLite / `rusqlite`** | Public Domain / MIT | Embedded local relational message and metadata vault |
| **Tantivy** | MIT | Full-text search index engine backed by encrypted disk segments |
| **`html5ever`** | MIT / Apache-2.0 | Standards-compliant HTML5 parser |
| **`mail-parser`** | Apache-2.0 / MIT | RFC 5322 and MIME email parser |
| **`image` / `resvg`** | MIT / Apache-2.0 / MPL-2.0 | Memory-safe raster and SVG pixel transcoding |
| **`rustls` / `rustls-platform-verifier` / `webpki-roots`** | Apache-2.0 / ISC / MIT / CDLA-Permissive-2.0 | Memory-safe TLS 1.3 transport and root trust verification |
| **RustCrypto (`sha2`, `sha1`, `hmac`, `hkdf`, `aes`, `ctr`, `chacha20poly1305`, `argon2`, `p256`)** | MIT / Apache-2.0 | Symmetric, hashing, key derivation, and signature primitives |
| **`ed25519-dalek` / `x25519-dalek`** | BSD-3-Clause | Ed25519 signature verification and X25519 key agreement |
| **`fips203`** | MIT / Apache-2.0 | FIPS 203 ML-KEM post-quantum key encapsulation |
| **`yrs`** | MIT | Yjs conflict-free replicated data type engine for collaborative drafts |
| **`encoding_rs` / `idna`** | Apache-2.0 / MIT | Legacy character-set decoding and UTS #39 / IDNA domain processing |
| **Mozilla ISPDB Autoconfig Data** | MPL-2.0 | Mail provider auto-configuration host and port directory (from the Thunderbird autoconfig database) |
| **Proton SRP-6a / Mail API Protocol Design** | MIT | Reference protocol specification (`ProtonMail/go-srp` and `ProtonMail/go-proton-api`) |

## Optional User-Installed Signed Packs (`.expack`)

Optional transport and local model packs installed by the user at runtime are distributed separately from the core EcclesiaMail binary, verified against the compiled maintainer Ed25519 public key, executed out-of-process in an OS sandbox, and remain governed by their respective upstream licenses.
