//! Bidirectional Incremental Sync, All-Folders Delta Cursors, Pagination, Outbound Flag/Move
//! Pushback, and Live IMAP IDLE / JMAP Push Wakeup helpers.
//!
//! Works directly with [`ecclesiamail_protocols::EmailProvider`] and persists per-account,
//! per-mailbox [`SyncCursor`] state inside `VaultPool` so every sync pass downloads only new
//! deltas and pushes Read/Unread, Star/Unstar, Archive, Spam, Trash, and Folder moves cleanly back
//! to the remote mail server.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use ecclesiamail_core::{AccountId, MailboxRole};
use ecclesiamail_protocols::pop3::Pop3UidlLedger;
use ecclesiamail_protocols::{
    EmailProvider, FlagMutation, FlagSet, IdleEvent, Mailbox, MailboxRole as ProtoMailboxRole,
    MessageFlag, SyncCursor,
};
use serde::{Deserialize, Serialize};

/// Persisted map of incremental [`SyncCursor`] entries keyed by `"{account_id}::{remote_mailbox_id}"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedSyncCursors {
    /// Stored delta sync cursors per account & remote mailbox.
    pub cursors: BTreeMap<String, SyncCursor>,
    /// Mapping of `"{account_id}::{canonical_msg_id}" -> RemoteMessageRef` so local UI triage
    /// actions (Read, Star, Archive, Trash, Spam, Move) can push directly to the remote server.
    #[serde(default)]
    pub remote_refs: BTreeMap<String, RemoteMessageRef>,
    /// Server-native `remote_id`s already fetched for a mailbox while catching up across multiple
    /// sync passes before advancing the mailbox's incremental cursor (`"{account_id}::{mailbox_id}"`).
    #[serde(default)]
    pub fetched_remote_ids: BTreeMap<String, BTreeSet<String>>,
    /// Persisted POP3 `UIDL` ledgers keyed by `account_id` so POP3 never re-downloads already
    /// collected messages and always advances to newer unseen mail.
    #[serde(default)]
    pub pop3_ledgers: BTreeMap<String, Pop3UidlLedger>,
}

/// Remote server identity for a locally stored message so bidirectional flag/move pushback can
/// target the exact server mailbox and message ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMessageRef {
    /// Remote mailbox identifier (IMAP folder name, Gmail label ID, Graph folder ID, JMAP ID).
    pub remote_mailbox_id: String,
    /// Server-native message identifier or UID string.
    pub remote_id: String,
}

impl PersistedSyncCursors {
    /// Canonical storage key for a mailbox sync cursor.
    #[must_use]
    pub fn cursor_key(account_id: &AccountId, remote_mailbox_id: &str) -> String {
        format!("{}::{}", account_id.as_str(), remote_mailbox_id)
    }

    /// Canonical storage key for a remote message reference.
    #[must_use]
    pub fn ref_key(account_id: &AccountId, canonical_msg_id: &str) -> String {
        format!(
            "{}::{}",
            account_id.as_str(),
            canonical_msg_id.trim().trim_matches(['<', '>'])
        )
    }

    /// Looks up the saved [`SyncCursor`] for `(account_id, remote_mailbox_id)`.
    #[must_use]
    pub fn get_cursor(&self, account_id: &AccountId, remote_mailbox_id: &str) -> SyncCursor {
        self.cursors
            .get(&Self::cursor_key(account_id, remote_mailbox_id))
            .cloned()
            .unwrap_or_else(|| SyncCursor {
                mailbox_id: remote_mailbox_id.to_owned(),
                ..Default::default()
            })
    }

    /// Saves an updated [`SyncCursor`] for `(account_id, remote_mailbox_id)`.
    pub fn put_cursor(&mut self, account_id: &AccountId, cursor: SyncCursor) {
        let key = Self::cursor_key(account_id, &cursor.mailbox_id);
        self.cursors.insert(key, cursor);
    }

    /// Records the remote mailbox & message ID for bidirectional pushback.
    pub fn record_remote_ref(
        &mut self,
        account_id: &AccountId,
        canonical_msg_id: &str,
        remote_mailbox_id: String,
        remote_id: String,
    ) {
        if canonical_msg_id.trim().is_empty() || remote_id.trim().is_empty() {
            return;
        }
        let key = Self::ref_key(account_id, canonical_msg_id);
        self.remote_refs.insert(
            key,
            RemoteMessageRef {
                remote_mailbox_id,
                remote_id,
            },
        );
        // Bound in-memory/serialized map to the 10,000 most recent entries.
        if self.remote_refs.len() > 10_000
            && let Some(first_key) = self.remote_refs.keys().next().cloned()
        {
            self.remote_refs.remove(&first_key);
        }
    }

    /// Looks up the remote mailbox & message ID for bidirectional pushback.
    #[must_use]
    pub fn lookup_remote_ref(
        &self,
        account_id: &AccountId,
        canonical_msg_id: &str,
    ) -> Option<&RemoteMessageRef> {
        self.remote_refs
            .get(&Self::ref_key(account_id, canonical_msg_id))
    }

    /// Builds an O(1) reverse lookup map `(lowercase_remote_mailbox_id, remote_id) -> canonical_msg_id`
    /// plus a mailbox-agnostic fallback `remote_id -> canonical_msg_id` for `account_id`, turning
    /// bulk flag/vanished delta reconciliation from O(changes * refs) into O(refs + changes).
    #[must_use]
    pub fn build_reverse_remote_index(
        &self,
        account_id: &AccountId,
    ) -> (
        std::collections::HashMap<(String, String), String>,
        std::collections::HashMap<String, String>,
    ) {
        let prefix = format!("{}::", account_id.as_str());
        let mut by_mb = std::collections::HashMap::new();
        let mut by_id = std::collections::HashMap::new();
        for (k, v) in &self.remote_refs {
            if let Some(canonical) = k.strip_prefix(&prefix) {
                let canonical_owned = canonical.to_owned();
                by_mb.insert(
                    (
                        v.remote_mailbox_id.to_ascii_lowercase(),
                        v.remote_id.clone(),
                    ),
                    canonical_owned.clone(),
                );
                by_id.entry(v.remote_id.clone()).or_insert(canonical_owned);
            }
        }
        (by_mb, by_id)
    }

    /// Reverse-looks up the local canonical `Message-ID` matching `(account_id, remote_mailbox_id,
    /// remote_id)` so inbound server flag changes and `VANISHED` removals reconcile cleanly.
    #[must_use]
    pub fn find_canonical_by_remote_id(
        &self,
        account_id: &AccountId,
        remote_mailbox_id: &str,
        remote_id: &str,
    ) -> Option<String> {
        let prefix = format!("{}::", account_id.as_str());
        self.remote_refs.iter().find_map(|(k, v)| {
            let canonical = k.strip_prefix(&prefix)?;
            if v.remote_id == remote_id
                && (remote_mailbox_id.is_empty()
                    || v.remote_mailbox_id.eq_ignore_ascii_case(remote_mailbox_id))
            {
                Some(canonical.to_owned())
            } else {
                None
            }
        })
    }

    /// Returns `true` if `remote_id` has already been fetched for `(account_id, remote_mailbox_id)`
    /// during an in-progress multi-pass sync catch-up.
    #[must_use]
    pub fn is_remote_id_fetched(
        &self,
        account_id: &AccountId,
        remote_mailbox_id: &str,
        remote_id: &str,
    ) -> bool {
        self.fetched_remote_ids
            .get(&Self::cursor_key(account_id, remote_mailbox_id))
            .is_some_and(|set| set.contains(remote_id))
    }

    /// Records a successfully fetched `remote_id` for `(account_id, remote_mailbox_id)` so a
    /// subsequent sync pass does not re-download it while catching up.
    pub fn record_fetched_remote_id(
        &mut self,
        account_id: &AccountId,
        remote_mailbox_id: &str,
        remote_id: String,
    ) {
        if remote_id.trim().is_empty() {
            return;
        }
        let key = Self::cursor_key(account_id, remote_mailbox_id);
        let set = self.fetched_remote_ids.entry(key).or_default();
        if set.len() < 50_000 {
            set.insert(remote_id);
        }
    }

    /// Clears temporary catch-up IDs once a mailbox cursor has caught up cleanly past all items.
    pub fn clear_fetched_remote_ids(&mut self, account_id: &AccountId, remote_mailbox_id: &str) {
        self.fetched_remote_ids
            .remove(&Self::cursor_key(account_id, remote_mailbox_id));
    }

    /// Returns the persisted [`Pop3UidlLedger`] for `account_id` (or an empty ledger on first sync).
    #[must_use]
    pub fn pop3_ledger(&self, account_id: &AccountId) -> Pop3UidlLedger {
        self.pop3_ledgers
            .get(account_id.as_str())
            .cloned()
            .unwrap_or_default()
    }

    /// Saves the updated [`Pop3UidlLedger`] for `account_id`.
    pub fn put_pop3_ledger(&mut self, account_id: &AccountId, ledger: Pop3UidlLedger) {
        self.pop3_ledgers
            .insert(account_id.as_str().to_owned(), ledger);
    }
}

/// Outbound local triage mutation queued to be pushed back to the remote mail server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteSyncMutation {
    /// Update Read (`\Seen`) and/or Starred (`\Flagged`) flags on remote message IDs.
    SetFlags {
        /// Remote mailbox containing the messages.
        remote_mailbox_id: String,
        /// Remote message IDs to update.
        remote_ids: Vec<String>,
        /// `Some(true)` adds `\Seen`, `Some(false)` removes `\Seen`, `None` leaves unchanged.
        seen: Option<bool>,
        /// `Some(true)` adds `\Flagged`, `Some(false)` removes `\Flagged`, `None` leaves unchanged.
        flagged: Option<bool>,
    },
    /// Move remote messages to a standard destination mailbox (`Archive`, `Trash`, `Spam`, `Inbox`).
    MoveToRole {
        /// Source remote mailbox ID.
        source_mailbox_id: String,
        /// Target local mailbox role mapped to the server's real folder/label ID.
        target_role: MailboxRole,
        /// Remote message IDs to move.
        remote_ids: Vec<String>,
    },
    /// Move remote messages into a named custom folder/label.
    MoveToNamedFolder {
        /// Source remote mailbox ID.
        source_mailbox_id: String,
        /// Target custom folder/label display name.
        target_folder_name: String,
        /// Remote message IDs to move.
        remote_ids: Vec<String>,
    },
}

/// Prioritizes remote mailboxes so `Inbox`, `Sent`, `Drafts`, `Archive`, `Trash`, `Spam` sync
/// first, followed by up to `max_custom` user folders/labels.
#[must_use]
pub fn prioritize_remote_mailboxes(
    mailboxes: &[Mailbox],
    max_custom: usize,
) -> Vec<(String, MailboxRole, Option<String>)> {
    const ROLE_ORDER: [(ProtoMailboxRole, MailboxRole); 6] = [
        (ProtoMailboxRole::Inbox, MailboxRole::Inbox),
        (ProtoMailboxRole::Sent, MailboxRole::Sent),
        (ProtoMailboxRole::Drafts, MailboxRole::Drafts),
        (ProtoMailboxRole::Archive, MailboxRole::Archive),
        (ProtoMailboxRole::Trash, MailboxRole::Trash),
        (ProtoMailboxRole::Spam, MailboxRole::Spam),
    ];

    let mut targets: Vec<(String, MailboxRole, Option<String>)> = Vec::new();
    for (proto_role, local_role) in ROLE_ORDER {
        for mb in mailboxes {
            if mb.selectable && mb.role == proto_role {
                targets.push((mb.id.clone(), local_role, None));
            }
        }
    }

    let mut custom_added = 0usize;
    for mb in mailboxes {
        if custom_added >= max_custom {
            break;
        }
        if mb.selectable && mb.role == ProtoMailboxRole::Custom {
            targets.push((mb.id.clone(), MailboxRole::Custom, Some(mb.name.clone())));
            custom_added += 1;
        }
    }

    if targets.is_empty()
        && let Some(first) = mailboxes.first()
    {
        targets.push((first.id.clone(), MailboxRole::Inbox, None));
    }
    targets
}

/// Finds the best remote mailbox ID matching `role` on `provider`.
#[must_use]
pub fn resolve_remote_mailbox_for_role(mailboxes: &[Mailbox], role: MailboxRole) -> Option<String> {
    let want = match role {
        MailboxRole::Inbox => ProtoMailboxRole::Inbox,
        MailboxRole::Sent => ProtoMailboxRole::Sent,
        MailboxRole::Drafts => ProtoMailboxRole::Drafts,
        MailboxRole::Archive => ProtoMailboxRole::Archive,
        MailboxRole::Trash => ProtoMailboxRole::Trash,
        MailboxRole::Spam => ProtoMailboxRole::Spam,
        MailboxRole::Starred => ProtoMailboxRole::Flagged,
        MailboxRole::AllMail => ProtoMailboxRole::AllMail,
        _ => ProtoMailboxRole::Custom,
    };
    mailboxes
        .iter()
        .find(|m| m.selectable && m.role == want)
        .map(|m| m.id.clone())
}

/// Pushes a single [`RemoteSyncMutation`] to `provider` over the live protocol adapter.
///
/// # Errors
/// Returns a plain-language error string if the server rejects the flag or move operation.
pub async fn push_mutation_to_provider(
    provider: &dyn EmailProvider,
    mutation: &RemoteSyncMutation,
) -> Result<(), String> {
    match mutation {
        RemoteSyncMutation::SetFlags {
            remote_mailbox_id,
            remote_ids,
            seen,
            flagged,
        } => {
            if remote_ids.is_empty() {
                return Ok(());
            }
            let mut add = FlagSet::new();
            let mut remove = FlagSet::new();
            if let Some(is_seen) = *seen {
                if is_seen {
                    add.standard.insert(MessageFlag::Seen);
                } else {
                    remove.standard.insert(MessageFlag::Seen);
                }
            }
            if let Some(is_flagged) = *flagged {
                if is_flagged {
                    add.standard.insert(MessageFlag::Flagged);
                } else {
                    remove.standard.insert(MessageFlag::Flagged);
                }
            }
            let flag_mut = FlagMutation {
                add,
                remove,
                unchanged_since_mod_seq: None,
            };
            provider
                .apply_flags(remote_mailbox_id, remote_ids, &flag_mut)
                .await
                .map_err(|e| e.to_string())
        }
        RemoteSyncMutation::MoveToRole {
            source_mailbox_id,
            target_role,
            remote_ids,
        } => {
            if remote_ids.is_empty() {
                return Ok(());
            }
            let mailboxes = provider.list_mailboxes().await.map_err(|e| e.to_string())?;
            let target_id = resolve_remote_mailbox_for_role(&mailboxes, *target_role)
                .ok_or_else(|| format!("Remote folder for {target_role:?} was not found."))?;
            if target_id == *source_mailbox_id {
                return Ok(());
            }
            provider
                .move_message(source_mailbox_id, &target_id, remote_ids)
                .await
                .map_err(|e| e.to_string())
        }
        RemoteSyncMutation::MoveToNamedFolder {
            source_mailbox_id,
            target_folder_name,
            remote_ids,
        } => {
            if remote_ids.is_empty() {
                return Ok(());
            }
            let mailboxes = provider.list_mailboxes().await.map_err(|e| e.to_string())?;
            let target_id = mailboxes
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(target_folder_name))
                .map(|m| m.id.clone())
                .ok_or_else(|| format!("Remote folder '{target_folder_name}' was not found."))?;
            if target_id == *source_mailbox_id {
                return Ok(());
            }
            provider
                .move_message(source_mailbox_id, &target_id, remote_ids)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

/// Waits for a real server push/IDLE wakeup event on `provider` (IMAP IDLE, JMAP push, or REST
/// watch) up to `watch_timeout`, returning `Ok(true)` when the server reported mailbox changes,
/// `Ok(false)` on clean timeout, or `Err(ProtocolError)` so callers back off cleanly on network
/// or rate-limit errors instead of reconnecting in a tight loop.
///
/// # Errors
/// Propagates [`ecclesiamail_protocols::ProtocolError`] from the underlying provider.
pub async fn watch_provider_push(
    provider: &dyn EmailProvider,
    inbox_mailbox_id: &str,
    watch_timeout: Duration,
) -> Result<bool, ecclesiamail_protocols::ProtocolError> {
    match provider.idle_watch(inbox_mailbox_id, watch_timeout).await {
        Ok(IdleEvent::Timeout) => Ok(false),
        Ok(_) => Ok(true),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_cursors_and_remote_refs_roundtrip() {
        let mut store = PersistedSyncCursors::default();
        let acc = AccountId::new("acc-gmail-1");
        let cur = SyncCursor {
            mailbox_id: "INBOX".to_owned(),
            uid_validity: Some(42),
            highest_uid: Some(999),
            highest_mod_seq: Some(1234),
            state_token: Some("hist-99".to_owned()),
        };
        store.put_cursor(&acc, cur.clone());
        assert_eq!(store.get_cursor(&acc, "INBOX"), cur);

        store.record_remote_ref(
            &acc,
            "<abc@example.org>",
            "INBOX".to_owned(),
            "999".to_owned(),
        );
        let found = store
            .lookup_remote_ref(&acc, "abc@example.org")
            .expect("lookup strips angle brackets");
        assert_eq!(found.remote_mailbox_id, "INBOX");
        assert_eq!(found.remote_id, "999");

        store.record_fetched_remote_id(&acc, "INBOX", "999".to_owned());
        assert!(store.is_remote_id_fetched(&acc, "INBOX", "999"));
        let mut ledger = Pop3UidlLedger::new();
        ledger.record_downloaded("uidl-01", chrono::Utc::now());
        store.put_pop3_ledger(&acc, ledger.clone());
        assert_eq!(store.pop3_ledger(&acc), ledger);

        let json = serde_json::to_vec(&store).expect("serialize");
        let back: PersistedSyncCursors = serde_json::from_slice(&json).expect("deserialize");
        assert_eq!(back, store);

        store.clear_fetched_remote_ids(&acc, "INBOX");
        assert!(!store.is_remote_id_fetched(&acc, "INBOX", "999"));
    }

    #[test]
    fn prioritizes_standard_roles_before_custom_folders() {
        let mk = |id: &str, name: &str, role: ProtoMailboxRole| Mailbox {
            id: id.to_owned(),
            name: name.to_owned(),
            delimiter: Some('/'),
            role,
            uid_validity: None,
            uid_next: None,
            highest_mod_seq: None,
            total_messages: 10,
            unread_messages: 1,
            selectable: true,
            delegated_owner: None,
        };
        let list = vec![
            mk("lbl-proj", "Projects", ProtoMailboxRole::Custom),
            mk("TRASH", "Trash", ProtoMailboxRole::Trash),
            mk("INBOX", "Inbox", ProtoMailboxRole::Inbox),
            mk("SENT", "Sent", ProtoMailboxRole::Sent),
            mk("ARCHIVE", "Archive", ProtoMailboxRole::Archive),
        ];
        let ordered = prioritize_remote_mailboxes(&list, 6);
        assert_eq!(ordered[0].0, "INBOX");
        assert_eq!(ordered[1].0, "SENT");
        assert_eq!(ordered[2].0, "ARCHIVE");
        assert_eq!(ordered[3].0, "TRASH");
        assert_eq!(ordered[4].0, "lbl-proj");
        assert_eq!(ordered[4].2.as_deref(), Some("Projects"));
    }
}
