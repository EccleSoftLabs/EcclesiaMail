//! Headless portability CLI, permission-gated MCP server, and zero-knowledge relay library for
//! EcclesiaMail.
//!
//! - [`mbox_eml`]: Lossless streaming RFC 4155 `.mbox` and byte-exact `.eml` import/export.
//! - [`pst_import`]: Read-only MS-PST header, NDB B-Tree, `Permutative`/`Cyclic` block decoder.
//! - [`mcp`]: Local JSON-RPC 2.0 MCP server (`mail.search`, `mail.read`, `mail.draft`, `mail.send`)
//!   gated by an explicit per-tool [`mcp::PermissionGrantTable`] (`mail.send` denied by default).
//! - [`relay_server`]: Self-hostable zero-knowledge relay storing only blind `UIDNEXT` wakes and
//!   authenticated E2EE CRDT frames with bounded framing and bearer authentication.

pub mod mbox_eml;
pub mod mcp;
pub mod pst_import;
pub mod relay_server;

pub use mbox_eml::{
    DEFAULT_ENVELOPE_DATE, MboxMessage, MboxReader, PortabilityError, export_eml, export_mbox,
    import_eml, import_mbox, write_mbox_message,
};
pub use mcp::{
    LocalMailStore, McpDraftRecord, McpErrorCode, McpGrantError, McpMessageRecord, McpServer,
    McpTool, McpVaultError, PermissionGrantTable, PersistedGrantFile, serve_stdio,
};
pub use pst_import::{
    PST_BTREE_PAGE_SIZE, PstCryptMethod, PstError, PstFormat, PstHeaderInfo, PstImportedMessage,
    PstSummary, cyclic_decode, cyclic_encode, inspect_pst_bytes, inspect_pst_file,
    parse_pst_messages, permute_decode, permute_encode,
};
pub use relay_server::{
    EncryptedCrdtFrame, MAX_CIPHERTEXT_BYTES, MAX_FRAMES_PER_ROOM, MAX_LINE_BYTES, MAX_ROOMS,
    MAX_WAKES, RelayEnvelope, RelayError, RelayRequest, RelayResponse, UidNextWake,
    ZeroKnowledgeRelay, serve_tcp, validate_bind_policy,
};
