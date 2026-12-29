//! Permission-gated local JSON-RPC 2.0 MCP server (`ecclesiamail-mcp`).
//!
//! Exposes `mail.search`, `mail.read`, `mail.draft`, and `mail.send`, enforcing an explicit
//! per-tool [`PermissionGrantTable`] where `mail.send` is **always denied by default** unless
//! explicitly enabled in a user-managed Settings grant file (never via untrusted CLI flags).

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;

use chrono::Utc;
use ecclesiamail_core::{
    CanonicalMessageId, ComposedDraft, EmailAddress, MailboxLink, MailboxRole, MessageFlags,
    MessageId, MessageRecord, MutationId, SenderDecision, StreamCategory, ThreadId,
    build_and_lint_rfc5322,
};
use ecclesiamail_crypto::{EnclaveError, KdfError, KeyStore, derive_vault_subkeys};
use ecclesiamail_store::{QueuedMutation, StoreError, ThreadListQuery, VaultPool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

const VAULT_KDF_DOMAIN: &str = "ecclesiamail-vault-v1";
const MAX_VAULT_SEARCH_THREADS: usize = 1_000;

/// JSON-RPC 2.0 error codes emitted by [`McpServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpErrorCode {
    /// Invalid JSON payload (`-32700`).
    ParseError = -32700,
    /// Invalid JSON-RPC request shape (`-32600`).
    InvalidRequest = -32600,
    /// Unknown JSON-RPC method or tool (`-32601`).
    MethodNotFound = -32601,
    /// Missing or invalid tool arguments (`-32602`).
    InvalidParams = -32602,
    /// Internal server or backing-store failure (`-32603`).
    InternalError = -32603,
    /// Explicit per-tool user permission grant is missing (`-32003`).
    PermissionDenied = -32003,
    /// Requested resource was not found (`-32004`).
    NotFound = -32004,
}

/// Errors returned when opening an encrypted EcclesiaMail vault directory for [`McpServer`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum McpVaultError {
    /// Enclave key unsealing or creation failed.
    #[error("failed unlocking vault master key: {0}")]
    Enclave(#[from] EnclaveError),
    /// Subkey derivation failed.
    #[error("failed deriving vault subkeys: {0}")]
    Kdf(#[from] KdfError),
    /// Opening or querying the encrypted SQLite/SQLCipher vault failed.
    #[error("failed opening encrypted mail vault: {0}")]
    Store(#[from] StoreError),
}

/// Errors returned when loading a Settings-managed MCP permission grant file.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum McpGrantError {
    /// Failed reading the grant file from disk.
    #[error("failed reading MCP grant file: {0}")]
    Io(#[from] std::io::Error),
    /// Grant file JSON is malformed.
    #[error("invalid MCP grant JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Unsupported schema version in the grant file.
    #[error("unsupported MCP grant schema version: {0}")]
    UnsupportedVersion(u32),
}

/// On-disk schema written by EcclesiaMail Settings (`mcp_grants.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedGrantFile {
    /// Schema version (must be `1`).
    pub grant_version: u32,
    /// Allow `mail.search` tool calls.
    #[serde(default)]
    pub allow_search: bool,
    /// Allow `mail.read` tool calls.
    #[serde(default)]
    pub allow_read: bool,
    /// Allow `mail.draft` tool calls.
    #[serde(default)]
    pub allow_draft: bool,
    /// Allow `mail.send` tool calls (explicit opt-in only; `false` by default).
    #[serde(default)]
    pub allow_send: bool,
}

/// Tools exposed by the EcclesiaMail MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum McpTool {
    /// Full-text search over local mailbox messages (`mail.search`).
    #[serde(rename = "mail.search")]
    MailSearch,
    /// Read a message's headers and plain body by ID (`mail.read`).
    #[serde(rename = "mail.read")]
    MailRead,
    /// Create a local RFC 5322 linted draft without sending (`mail.draft`).
    #[serde(rename = "mail.draft")]
    MailDraft,
    /// Dispatch an outbound RFC 5322 linted message (`mail.send`, OFF by default).
    #[serde(rename = "mail.send")]
    MailSend,
}

impl McpTool {
    /// Canonical MCP tool identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MailSearch => "mail.search",
            Self::MailRead => "mail.read",
            Self::MailDraft => "mail.draft",
            Self::MailSend => "mail.send",
        }
    }

    /// Parses a tool name into [`McpTool`].
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "mail.search" => Some(Self::MailSearch),
            "mail.read" => Some(Self::MailRead),
            "mail.draft" => Some(Self::MailDraft),
            "mail.send" => Some(Self::MailSend),
            _ => None,
        }
    }
}

impl std::str::FromStr for McpTool {
    type Err = ecclesiamail_core::ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| ecclesiamail_core::ParseEnumError {
            kind: "McpTool",
            value: s.to_owned(),
        })
    }
}

/// Explicit per-tool permission table controlling MCP tool execution.
///
/// [`Default`] grants **zero** tools (strict deny-by-default), and [`Self::read_only`] enables
/// only `mail.search` and `mail.read` while keeping `mail.draft` and `mail.send` denied.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PermissionGrantTable {
    granted: BTreeSet<McpTool>,
}

impl PermissionGrantTable {
    /// Creates an empty grant table denying every tool (including `mail.send`).
    #[must_use]
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Creates a read-only grant table allowing `mail.search` and `mail.read`, while denying
    /// `mail.draft` and `mail.send`.
    #[must_use]
    pub fn read_only() -> Self {
        let mut table = Self::deny_all();
        table.grant(McpTool::MailSearch);
        table.grant(McpTool::MailRead);
        table
    }

    /// Loads explicit per-tool grants from a Settings-owned `mcp_grants.json` file.
    ///
    /// # Errors
    /// Returns [`McpGrantError`] if the file cannot be read, parsed, or uses an unknown version.
    pub fn load_from_grant_file(path: &Path) -> Result<Self, McpGrantError> {
        let raw = fs::read_to_string(path)?;
        let parsed: PersistedGrantFile = serde_json::from_str(&raw)?;
        if parsed.grant_version != 1 {
            return Err(McpGrantError::UnsupportedVersion(parsed.grant_version));
        }
        let mut table = Self::deny_all();
        if parsed.allow_search {
            table.grant(McpTool::MailSearch);
        }
        if parsed.allow_read {
            table.grant(McpTool::MailRead);
        }
        if parsed.allow_draft {
            table.grant(McpTool::MailDraft);
        }
        if parsed.allow_send {
            table.grant(McpTool::MailSend);
        }
        Ok(table)
    }

    /// Explicitly grants permission for `tool`.
    pub fn grant(&mut self, tool: McpTool) {
        self.granted.insert(tool);
    }

    /// Revokes permission for `tool`.
    pub fn revoke(&mut self, tool: McpTool) {
        self.granted.remove(&tool);
    }

    /// Returns `true` only if `tool` has an active explicit grant.
    #[must_use]
    pub fn is_granted(&self, tool: McpTool) -> bool {
        self.granted.contains(&tool)
    }
}

/// Indexed message entry stored in [`LocalMailStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpMessageRecord {
    /// Stable message identifier.
    pub id: String,
    /// Sender email address.
    pub from: String,
    /// Recipient email address.
    pub to: String,
    /// Message subject.
    pub subject: String,
    /// Plain-text message body.
    pub body: String,
}

/// Saved or dispatched RFC 5322 draft recorded by [`LocalMailStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDraftRecord {
    /// Generated RFC 5322 `Message-ID`.
    pub message_id: String,
    /// Recipient address.
    pub to: String,
    /// Subject line.
    pub subject: String,
    /// Complete linted RFC 5322 payload.
    pub raw_rfc5322: String,
    /// Whether this record was dispatched via `mail.send`.
    pub sent: bool,
}

/// Local mailbox backing store served by [`McpServer`].
#[derive(Debug, Clone, Default)]
pub struct LocalMailStore {
    /// Default sender identity for drafts and outbound mail.
    pub account_address: String,
    /// Indexed messages available to `mail.search` and `mail.read`.
    pub messages: Vec<McpMessageRecord>,
    /// Created drafts and sent outbox records.
    pub drafts: Vec<McpDraftRecord>,
}

impl LocalMailStore {
    /// Creates a store bound to `account_address`.
    #[must_use]
    pub fn new(account_address: impl Into<String>) -> Self {
        Self {
            account_address: account_address.into(),
            messages: Vec::new(),
            drafts: Vec::new(),
        }
    }

    /// Populates the store from a local RFC 4155 `.mbox` file so `mail.search` and `mail.read`
    /// operate over real user archives.
    ///
    /// # Errors
    /// Returns [`crate::PortabilityError`] if reading or parsing the `.mbox` fails.
    pub fn load_from_mbox(
        account_address: impl Into<String>,
        mbox_path: &Path,
    ) -> Result<Self, crate::PortabilityError> {
        let mut store = Self::new(account_address);
        let imported = crate::import_mbox(mbox_path)?;
        for (idx, msg) in imported.into_iter().enumerate() {
            let text = String::from_utf8_lossy(&msg.raw_rfc5322);
            let mut from = msg.envelope_sender;
            let mut to = String::new();
            let mut subject = String::new();
            let mut body_lines = Vec::new();
            let mut in_body = false;

            for line in text.lines() {
                if !in_body {
                    if line.trim().is_empty() {
                        in_body = true;
                        continue;
                    }
                    if let Some(v) = line.strip_prefix("From:") {
                        from = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("To:") {
                        to = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("Subject:") {
                        subject = v.trim().to_owned();
                    }
                } else {
                    body_lines.push(line);
                }
            }
            store.messages.push(McpMessageRecord {
                id: format!("mbox-{}", idx + 1),
                from,
                to,
                subject,
                body: body_lines.join("\n"),
            });
        }
        Ok(store)
    }
}

/// Local JSON-RPC 2.0 MCP server gated by [`PermissionGrantTable`].
#[derive(Debug)]
pub struct McpServer {
    grants: PermissionGrantTable,
    store: LocalMailStore,
    vault: Option<VaultPool>,
}

impl McpServer {
    /// Creates an MCP server with the given permission table and local store.
    #[must_use]
    pub const fn new(grants: PermissionGrantTable, store: LocalMailStore) -> Self {
        Self {
            grants,
            store,
            vault: None,
        }
    }

    /// Creates an MCP server backed by an already-opened encrypted [`VaultPool`].
    ///
    /// Live `mail.search` and `mail.read` calls query `vault` directly, `mail.draft` persists
    /// linted drafts into `vault`, and explicitly granted `mail.send` calls enqueue outbound
    /// `"send"` mutations into `vault`'s offline outbox queue.
    #[must_use]
    pub fn with_vault(
        grants: PermissionGrantTable,
        mut store: LocalMailStore,
        vault: VaultPool,
    ) -> Self {
        if store.account_address.trim().is_empty()
            && let Ok(accounts) = vault.list_accounts()
            && let Some(primary) = accounts.first()
        {
            store.account_address.clone_from(&primary.email);
        }
        Self {
            grants,
            store,
            vault: Some(vault),
        }
    }

    /// Opens an encrypted EcclesiaMail vault directory (`vault_dir/vault.db`) using the native OS
    /// enclave [`KeyStore`] and constructs a [`VaultPool`]-backed [`McpServer`].
    ///
    /// # Errors
    /// Returns [`McpVaultError`] if the enclave key cannot be unsealed, subkeys cannot be derived,
    /// or `vault.db` cannot be opened.
    pub fn open_vault(
        grants: PermissionGrantTable,
        vault_dir: &Path,
        account_override: Option<String>,
    ) -> Result<Self, McpVaultError> {
        let db_path = vault_dir.join("vault.db");
        let enclave_subdir = vault_dir.join("enclave");
        let keys_subdir = vault_dir.join("keys");
        let (enclave_root, preferred_names): (&Path, &[&str]) =
            if enclave_subdir.join("vault-master.sealed").exists() {
                (&enclave_subdir, &["vault-master", "vault_master", "master"])
            } else if vault_dir.join("vault-master.sealed").exists()
                || vault_dir.join("vault_master.sealed").exists()
                || vault_dir.join("master.sealed").exists()
            {
                (vault_dir, &["vault-master", "vault_master", "master"])
            } else if keys_subdir.join("vault_master.sealed").exists()
                || keys_subdir.join("vault-master.sealed").exists()
                || keys_subdir.join("master.sealed").exists()
            {
                (&keys_subdir, &["vault_master", "vault-master", "master"])
            } else {
                (&enclave_subdir, &["vault-master", "vault_master", "master"])
            };
        let key_store = KeyStore::open(enclave_root)?;
        let master_key = if db_path.exists() {
            let mut loaded = None;
            let mut last_err = None;
            for name in preferred_names {
                match key_store.load_master_key(name) {
                    Ok(key) => {
                        loaded = Some(key);
                        break;
                    }
                    Err(EnclaveError::KeyNotFound(n)) => {
                        last_err = Some(EnclaveError::KeyNotFound(n));
                    }
                    Err(err) => return Err(McpVaultError::Enclave(err)),
                }
            }
            match loaded {
                Some(key) => key,
                None => {
                    return Err(McpVaultError::Enclave(last_err.unwrap_or_else(|| {
                        EnclaveError::KeyNotFound("vault-master".to_owned())
                    })));
                }
            }
        } else {
            key_store.load_or_create_master_key("vault-master")?
        };
        let subkeys = derive_vault_subkeys(&master_key, VAULT_KDF_DOMAIN)?;
        let pool = VaultPool::open(&db_path, &subkeys.sqlcipher_key)?;
        let account_addr = account_override.unwrap_or_default();
        Ok(Self::with_vault(
            grants,
            LocalMailStore::new(account_addr),
            pool,
        ))
    }

    /// Borrows the active permission grant table.
    #[must_use]
    pub const fn grants(&self) -> &PermissionGrantTable {
        &self.grants
    }

    /// Mutably borrows the active permission grant table to grant or revoke tools at runtime.
    pub const fn grants_mut(&mut self) -> &mut PermissionGrantTable {
        &mut self.grants
    }

    /// Borrows the underlying local mailbox store.
    #[must_use]
    pub const fn store(&self) -> &LocalMailStore {
        &self.store
    }

    /// Borrows the attached encrypted [`VaultPool`], if configured via `--vault`.
    #[must_use]
    pub const fn vault(&self) -> Option<&VaultPool> {
        self.vault.as_ref()
    }

    /// Handles a single JSON-RPC 2.0 request string and returns the JSON-RPC 2.0 response string.
    #[must_use]
    pub fn handle_json_line(&mut self, line: &str) -> String {
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    Value::Null,
                    McpErrorCode::ParseError,
                    format!("invalid JSON: {err}"),
                )
                .to_string();
            }
        };
        self.handle_value(&req).to_string()
    }

    /// Handles a parsed JSON-RPC 2.0 request [`Value`] and produces a response [`Value`].
    #[must_use]
    pub fn handle_value(&mut self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return error_response(
                id,
                McpErrorCode::InvalidRequest,
                "missing jsonrpc \"2.0\" field",
            );
        }
        let Some(method) = req.get("method").and_then(Value::as_str) else {
            return error_response(id, McpErrorCode::InvalidRequest, "missing method field");
        };
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": { "name": "ecclesiamail-mcp", "version": env!("CARGO_PKG_VERSION") },
                    "capabilities": { "tools": {} }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "mail.search",
                            "description": "Search local mailbox messages",
                            "granted": self.grants.is_granted(McpTool::MailSearch)
                        },
                        {
                            "name": "mail.read",
                            "description": "Read a local message by id",
                            "granted": self.grants.is_granted(McpTool::MailRead)
                        },
                        {
                            "name": "mail.draft",
                            "description": "Create an RFC 5322 linted local draft",
                            "granted": self.grants.is_granted(McpTool::MailDraft)
                        },
                        {
                            "name": "mail.send",
                            "description": "Send an RFC 5322 linted message (denied by default)",
                            "granted": self.grants.is_granted(McpTool::MailSend)
                        }
                    ]
                }
            }),
            "tools/call" => self.handle_tool_call(id, &params),
            other => error_response(
                id,
                McpErrorCode::MethodNotFound,
                format!("unknown method `{other}`"),
            ),
        }
    }

    fn handle_tool_call(&mut self, id: Value, params: &Value) -> Value {
        let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
            return error_response(id, McpErrorCode::InvalidParams, "missing tool `name`");
        };
        let Some(tool) = McpTool::parse(tool_name) else {
            return error_response(
                id,
                McpErrorCode::MethodNotFound,
                format!("unknown tool `{tool_name}`"),
            );
        };
        if !self.grants.is_granted(tool) {
            return error_response(
                id,
                McpErrorCode::PermissionDenied,
                format!(
                    "permission denied for tool `{}`: explicit user grant required",
                    tool.as_str()
                ),
            );
        }

        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        match tool {
            McpTool::MailSearch => self.exec_search(id, &args),
            McpTool::MailRead => self.exec_read(id, &args),
            McpTool::MailDraft => self.exec_compose(id, &args, false),
            McpTool::MailSend => self.exec_compose(id, &args, true),
        }
    }

    fn exec_search(&self, id: Value, args: &Value) -> Value {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut seen_ids = HashSet::new();
        let mut hits: Vec<Value> = Vec::new();

        if let Some(pool) = &self.vault
            && let Ok(accounts) = pool.list_accounts()
        {
            for account in accounts {
                let thread_query = ThreadListQuery {
                    account_id: account.id,
                    mailbox_id: None,
                    stream_category: None,
                    limit: MAX_VAULT_SEARCH_THREADS,
                    offset: 0,
                };
                if let Ok(threads) = pool.list_threads_virtualized(&thread_query) {
                    for thread in threads {
                        if let Ok(messages) = pool.get_thread_messages(&thread.thread_id) {
                            for msg in messages {
                                let record = message_record_to_mcp(&msg);
                                if seen_ids.insert(record.id.clone())
                                    && matches_search_query(&record, &query)
                                {
                                    hits.push(json!({
                                        "id": record.id,
                                        "from": record.from,
                                        "subject": record.subject
                                    }));
                                }
                            }
                        }
                    }
                }
            }
        }

        for m in &self.store.messages {
            if seen_ids.insert(m.id.clone()) && matches_search_query(m, &query) {
                hits.push(json!({
                    "id": m.id,
                    "from": m.from,
                    "subject": m.subject
                }));
            }
        }

        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "matches": hits }
        })
    }

    fn exec_read(&self, id: Value, args: &Value) -> Value {
        let Some(msg_id) = args.get("id").and_then(Value::as_str) else {
            return error_response(id, McpErrorCode::InvalidParams, "missing `id` argument");
        };
        if let Some(pool) = &self.vault {
            match pool.get_message(&MessageId::new(msg_id)) {
                Ok(Some(msg)) => {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": message_record_to_mcp(&msg)
                    });
                }
                Ok(None) => {}
                Err(err) => {
                    return error_response(
                        id,
                        McpErrorCode::InternalError,
                        format!("vault read failed: {err}"),
                    );
                }
            }
        }
        match self.store.messages.iter().find(|m| m.id == msg_id) {
            Some(msg) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": msg
            }),
            None => error_response(
                id,
                McpErrorCode::NotFound,
                format!("message `{msg_id}` not found"),
            ),
        }
    }

    fn exec_compose(&mut self, id: Value, args: &Value, send: bool) -> Value {
        let Some(to) = args.get("to").and_then(Value::as_str) else {
            return error_response(id, McpErrorCode::InvalidParams, "missing `to` argument");
        };
        let subject = args
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let body = args
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        let from_addr = if self.store.account_address.trim().is_empty() {
            "user@localhost.localdomain".to_owned()
        } else {
            self.store.account_address.clone()
        };

        let draft = ComposedDraft {
            from: EmailAddress {
                display_name: None,
                address: from_addr.clone(),
            },
            to: vec![EmailAddress {
                display_name: None,
                address: to.to_owned(),
            }],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: None,
            subject: subject.clone(),
            body_plain: Some(body.clone()),
            body_html: None,
            in_reply_to: None,
            references: Vec::new(),
            attachments: Vec::new(),
            timestamp_utc: None,
            extra_headers: Vec::new(),
        };

        let linted = match build_and_lint_rfc5322(&draft) {
            Ok(msg) => msg,
            Err(err) => {
                return error_response(
                    id,
                    McpErrorCode::InvalidParams,
                    format!("RFC 5322 pre-flight linter rejected draft: {err}"),
                );
            }
        };

        let mut persisted_to_vault = false;
        if let Some(pool) = &self.vault {
            match persist_composed_to_vault(
                pool,
                &from_addr,
                to,
                &subject,
                &body,
                &linted.message_id,
                &linted.raw_rfc5322,
                send,
            ) {
                Ok(()) => persisted_to_vault = true,
                Err(err) => {
                    return error_response(
                        id,
                        McpErrorCode::InternalError,
                        format!("vault persistence failed: {err}"),
                    );
                }
            }
        }

        let record = McpDraftRecord {
            message_id: linted.message_id.clone(),
            to: to.to_owned(),
            subject,
            raw_rfc5322: linted.raw_rfc5322,
            sent: send,
        };
        self.store.drafts.push(record);

        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "message_id": linted.message_id,
                "status": if send { "queued_for_send" } else { "draft_saved" },
                "warnings": linted.warnings.len(),
                "persisted_to_vault": persisted_to_vault
            }
        })
    }
}

fn matches_search_query(msg: &McpMessageRecord, query_lower: &str) -> bool {
    query_lower.is_empty()
        || msg.subject.to_ascii_lowercase().contains(query_lower)
        || msg.from.to_ascii_lowercase().contains(query_lower)
        || msg.body.to_ascii_lowercase().contains(query_lower)
}

fn message_record_to_mcp(msg: &MessageRecord) -> McpMessageRecord {
    let to = msg
        .to
        .iter()
        .map(|addr| addr.address.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let body = msg
        .body_plain
        .clone()
        .unwrap_or_else(|| msg.snippet.clone());
    McpMessageRecord {
        id: msg.id.as_str().to_owned(),
        from: msg.from.address.clone(),
        to,
        subject: msg.subject.clone(),
        body,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper persisting pre-validated compose fields to vault"
)]
fn persist_composed_to_vault(
    pool: &VaultPool,
    from_addr: &str,
    to_addr: &str,
    subject: &str,
    body: &str,
    message_id: &str,
    raw_rfc5322: &str,
    send: bool,
) -> Result<(), StoreError> {
    let accounts = pool.list_accounts()?;
    let account = accounts
        .iter()
        .find(|a| a.email.eq_ignore_ascii_case(from_addr))
        .or_else(|| accounts.first())
        .ok_or_else(|| StoreError::Integrity("vault contains no configured account".to_owned()))?;
    let mailboxes = pool.list_mailboxes(&account.id)?;
    let now_ms = Utc::now().timestamp_millis();

    if send {
        let outbox_id = mailboxes
            .iter()
            .find(|m| m.role == MailboxRole::Outbox || m.role == MailboxRole::Sent)
            .map(|m| m.id.clone());
        let mutation = QueuedMutation {
            id: MutationId::new(Uuid::now_v7().to_string()),
            account_id: account.id.clone(),
            canonical_msg_id: CanonicalMessageId::new(message_id),
            mailbox_id: outbox_id,
            remote_uid: None,
            op_kind: "send".to_owned(),
            payload: raw_rfc5322.as_bytes().to_vec(),
            created_at_ms: now_ms,
            leased_until_ms: 0,
            attempt_count: 0,
        };
        pool.enqueue_mutation(&mutation)?;
    } else {
        let drafts_id = mailboxes
            .iter()
            .find(|m| m.role == MailboxRole::Drafts)
            .or_else(|| mailboxes.first())
            .map(|m| m.id.clone());
        let msg_uuid = Uuid::now_v7().to_string();
        let msg_id = MessageId::new(format!("mcp-draft-{msg_uuid}"));
        let snippet: String = body.chars().take(160).collect();
        let record = MessageRecord {
            id: msg_id.clone(),
            account_id: account.id.clone(),
            thread_id: ThreadId::new(format!("thr-{msg_uuid}")),
            canonical_msg_id: CanonicalMessageId::new(message_id),
            subject: subject.to_owned(),
            from: EmailAddress::bare(from_addr),
            to: vec![EmailAddress::bare(to_addr)],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            in_reply_to: None,
            references: Vec::new(),
            date_ms: now_ms,
            received_ms: now_ms,
            snippet,
            body_plain: Some(body.to_owned()),
            body_html: None,
            raw_blob_hash: None,
            size_bytes: raw_rfc5322.len() as u64,
            flags: MessageFlags::DRAFT,
            stream_category: StreamCategory::All,
            sender_decision: SenderDecision::Allowed,
            attachments: Vec::new(),
        };
        let links: Vec<MailboxLink> = drafts_id
            .into_iter()
            .map(|mailbox_id| MailboxLink {
                message_id: msg_id.clone(),
                mailbox_id,
                remote_uid: None,
                mod_seq: None,
            })
            .collect();
        pool.upsert_message_with_labels(&record, &links)?;
    }
    Ok(())
}

/// Runs a newline-delimited JSON-RPC 2.0 MCP loop over `reader` and `writer`.
///
/// # Errors
/// Returns `std::io::Error` if reading or writing fails.
pub fn serve_stdio<R: BufRead, W: Write>(
    server: &mut McpServer,
    mut reader: R,
    mut writer: W,
) -> std::io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = server.handle_json_line(trimmed);
        writeln!(writer, "{response}")?;
        writer.flush()?;
    }
    Ok(())
}

fn error_response(id: Value, code: McpErrorCode, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code as i32,
            "message": message.into()
        }
    })
}
