//! Dual-tier encrypted full-text search pairing a `< 1 ms` live `RamDirectory`
//! with debounced persistence into [`EncryptedVaultDirectory`].
//!
//! Supports structured mail filters (`from:`, `to:`, `subject:`, `has:attachment`,
//! `is:unread`, `is:read`, `is:flagged`, `after:YYYY-MM-DD`, `before:YYYY-MM-DD`)
//! alongside full-text queries across subject, sender, recipients, and body.

use std::collections::{HashMap, HashSet};
use std::ops::Bound;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{NaiveDate, TimeZone, Utc};
use ecclesiamail_core::{AccountId, MessageId, MessageRecord, ThreadId};
use tantivy::collector::TopDocs;
use tantivy::query::{
    AllQuery, BooleanQuery, FuzzyTermQuery, Occur, PhrasePrefixQuery, Query, QueryParser,
    RangeQuery, TermQuery,
};
use tantivy::schema::{
    FAST, Field, INDEXED, IndexRecordOption, STORED, STRING, Schema, TEXT, TantivyDocument, Value,
};
use tantivy::tokenizer::{LowerCaser, RemoveLongFilter, SimpleTokenizer, TextAnalyzer};
use tantivy::{Index, IndexReader, IndexWriter, ReloadPolicy, Term};

use crate::schema::StoreError;
use crate::vault_dir::EncryptedVaultDirectory;

const LIVE_WRITER_HEAP_BYTES: usize = 15_000_000;
const VAULT_WRITER_HEAP_BYTES: usize = 15_000_000;
const DEFAULT_DEBOUNCE_SECS: u64 = 5;

/// Flattened email document indexed by [`DualTierSearch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedEmailDoc {
    /// Local message identifier.
    pub message_id: MessageId,
    /// Conversation thread identifier.
    pub thread_id: ThreadId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Sender address and display name text.
    pub from: String,
    /// Combined `To` / `Cc` recipient addresses and display names.
    pub to: String,
    /// Message subject line.
    pub subject: String,
    /// Plain-text searchable body (falling back to snippet when body is not hydrated).
    pub body: String,
    /// Message timestamp in Unix milliseconds.
    pub date_ms: i64,
    /// Whether the message is currently unread (`!SEEN`).
    pub is_unread: bool,
    /// Whether the message is currently flagged/starred.
    pub is_flagged: bool,
    /// Whether the message carries non-inline attachments.
    pub has_attachment: bool,
}

impl From<&MessageRecord> for IndexedEmailDoc {
    fn from(msg: &MessageRecord) -> Self {
        let from = match &msg.from.display_name {
            Some(name) if !name.is_empty() => format!("{name} {}", msg.from.address),
            _ => msg.from.address.clone(),
        };
        let to = msg
            .to
            .iter()
            .chain(&msg.cc)
            .map(|a| match &a.display_name {
                Some(name) if !name.is_empty() => format!("{name} {}", a.address),
                _ => a.address.clone(),
            })
            .collect::<Vec<_>>()
            .join(" ");
        let body = msg
            .body_plain
            .clone()
            .unwrap_or_else(|| msg.snippet.clone());
        let has_attachment = msg
            .flags
            .contains(ecclesiamail_core::MessageFlags::HAS_ATTACHMENTS)
            || msg.attachments.iter().any(|a| !a.is_inline);

        Self {
            message_id: msg.id.clone(),
            thread_id: msg.thread_id.clone(),
            account_id: msg.account_id.clone(),
            from,
            to,
            subject: msg.subject.clone(),
            body,
            date_ms: msg.date_ms,
            is_unread: !msg.flags.is_seen(),
            is_flagged: msg.flags.is_flagged(),
            has_attachment,
        }
    }
}

/// Ranked search result emitted by [`DualTierSearch::search`].
#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    /// Matched local message identifier.
    pub message_id: MessageId,
    /// Matched conversation thread identifier.
    pub thread_id: ThreadId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Message timestamp in Unix milliseconds.
    pub date_ms: i64,
    /// Relevance score returned by Tantivy BM25.
    pub score: f32,
}

/// Structured filters parsed from a user search query string.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedSearchQuery {
    /// Sender filter terms (`from:...`).
    pub from_terms: Vec<String>,
    /// Recipient filter terms (`to:...`).
    pub to_terms: Vec<String>,
    /// Subject filter terms (`subject:...`).
    pub subject_terms: Vec<String>,
    /// Optional attachment presence filter (`has:attachment`).
    pub has_attachment: Option<bool>,
    /// Optional unread status filter (`is:unread` / `is:read`).
    pub is_unread: Option<bool>,
    /// Optional flagged status filter (`is:flagged`).
    pub is_flagged: Option<bool>,
    /// Optional inclusive lower date bound in Unix milliseconds (`after:YYYY-MM-DD`).
    pub after_ms: Option<i64>,
    /// Optional exclusive upper date bound in Unix milliseconds (`before:YYYY-MM-DD`).
    pub before_ms: Option<i64>,
    /// Remaining free-text terms matching across subject, from, to, and body.
    pub free_terms: Vec<String>,
}

impl ParsedSearchQuery {
    /// Parses a mail search query containing optional structured operators and free text.
    #[must_use]
    pub fn parse(input: &str) -> Self {
        let mut parsed = Self::default();
        for token in tokenize_query(input) {
            if let Some((key, raw_val)) = token.split_once(':') {
                let val = raw_val.trim_matches('"').trim();
                if val.is_empty() {
                    continue;
                }
                match key.to_ascii_lowercase().as_str() {
                    "from" => parsed.from_terms.push(val.to_owned()),
                    "to" => parsed.to_terms.push(val.to_owned()),
                    "subject" => parsed.subject_terms.push(val.to_owned()),
                    "has" => match val.to_ascii_lowercase().as_str() {
                        "attachment" | "attachments" => parsed.has_attachment = Some(true),
                        _ => parsed.free_terms.push(token),
                    },
                    "is" => match val.to_ascii_lowercase().as_str() {
                        "unread" => parsed.is_unread = Some(true),
                        "read" => parsed.is_unread = Some(false),
                        "flagged" | "starred" => parsed.is_flagged = Some(true),
                        _ => parsed.free_terms.push(token),
                    },
                    "after" => {
                        if let Some(ms) = parse_date_start_ms(val) {
                            parsed.after_ms = Some(ms);
                        }
                    }
                    "before" => {
                        if let Some(ms) = parse_date_start_ms(val) {
                            parsed.before_ms = Some(ms);
                        }
                    }
                    _ => parsed.free_terms.push(token),
                }
            } else if !token.is_empty() {
                parsed.free_terms.push(token);
            }
        }
        parsed
    }
}

impl std::str::FromStr for ParsedSearchQuery {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse(s))
    }
}

#[derive(Clone, Copy)]
struct SearchFields {
    message_id: Field,
    thread_id: Field,
    account_id: Field,
    from: Field,
    to: Field,
    subject: Field,
    body: Field,
    date_ms: Field,
    is_unread: Field,
    is_flagged: Field,
    has_attachment: Field,
}

struct LiveTierState {
    pending_docs: HashMap<MessageId, IndexedEmailDoc>,
    deleted_ids: HashSet<MessageId>,
    last_write_at: Option<Instant>,
}

/// Dual-tier full-text search engine combining a `< 1 ms` live `RamDirectory` buffer
/// with durable per-block AEAD encrypted [`EncryptedVaultDirectory`] persistence.
///
/// Tantivy `IndexWriter` heaps are allocated lazily only during indexing/flush commits and
/// dropped immediately afterward so idle memory overhead stays near zero.
pub struct DualTierSearch {
    schema: Schema,
    fields: SearchFields,
    vault_dir: EncryptedVaultDirectory,
    vault_index: Index,
    vault_reader: IndexReader,
    vault_write_lock: Mutex<()>,
    live_index: Index,
    live_reader: IndexReader,
    live_state: Mutex<LiveTierState>,
    debounce_window: Duration,
}

impl std::fmt::Debug for DualTierSearch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DualTierSearch")
            .field("vault_root", &self.vault_dir.root_dir())
            .field("debounce_window", &self.debounce_window)
            .finish_non_exhaustive()
    }
}

impl DualTierSearch {
    /// Opens or creates a [`DualTierSearch`] backed by `vault_dir` with a default 5-second debounce window.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the encrypted Tantivy index cannot be opened or initialized.
    pub fn open(vault_dir: EncryptedVaultDirectory) -> Result<Self, StoreError> {
        Self::open_with_debounce(vault_dir, Duration::from_secs(DEFAULT_DEBOUNCE_SECS))
    }

    /// Opens or creates a [`DualTierSearch`] with a custom live-to-vault flush debounce duration.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the encrypted Tantivy index cannot be opened or initialized.
    pub fn open_with_debounce(
        vault_dir: EncryptedVaultDirectory,
        debounce_window: Duration,
    ) -> Result<Self, StoreError> {
        let (schema, fields) = build_email_schema();

        let vault_index = Index::open_or_create(vault_dir.clone(), schema.clone())?;
        register_email_tokenizer(&vault_index);
        let vault_reader = vault_index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;

        let live_index = Index::create_in_ram(schema.clone());
        register_email_tokenizer(&live_index);
        let live_reader = live_index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;

        Ok(Self {
            schema,
            fields,
            vault_dir,
            vault_index,
            vault_reader,
            vault_write_lock: Mutex::new(()),
            live_index,
            live_reader,
            live_state: Mutex::new(LiveTierState {
                pending_docs: HashMap::new(),
                deleted_ids: HashSet::new(),
                last_write_at: None,
            }),
            debounce_window,
        })
    }

    /// Returns a reference to the underlying [`EncryptedVaultDirectory`].
    #[must_use]
    pub fn vault_directory(&self) -> &EncryptedVaultDirectory {
        &self.vault_dir
    }

    /// Indexes a document into the live `RamDirectory` tier for immediate `< 1 ms` search visibility.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the live Tantivy writer fails to commit.
    pub fn index_document_live(&self, doc: IndexedEmailDoc) -> Result<(), StoreError> {
        let mut live = self
            .live_state
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        live.deleted_ids.remove(&doc.message_id);
        {
            let mut writer: IndexWriter<TantivyDocument> = self
                .live_index
                .writer_with_num_threads(1, LIVE_WRITER_HEAP_BYTES)?;
            let term = Term::from_field_text(self.fields.message_id, doc.message_id.as_str());
            writer.delete_term(term);
            writer.add_document(to_tantivy_doc(self.fields, &doc))?;
            writer.commit()?;
        }
        live.pending_docs.insert(doc.message_id.clone(), doc);
        live.last_write_at = Some(Instant::now());
        drop(live);

        self.live_reader.reload()?;
        Ok(())
    }

    /// Indexes a batch of documents into the live `RamDirectory` tier using a single Tantivy
    /// writer transaction, single commit, and single reader reload for blazing-fast sync ingest.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the live Tantivy writer fails to commit.
    pub fn index_documents_live_batch(&self, docs: Vec<IndexedEmailDoc>) -> Result<(), StoreError> {
        if docs.is_empty() {
            return Ok(());
        }
        let mut live = self
            .live_state
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        {
            let mut writer: IndexWriter<TantivyDocument> = self
                .live_index
                .writer_with_num_threads(1, LIVE_WRITER_HEAP_BYTES)?;
            for doc in &docs {
                live.deleted_ids.remove(&doc.message_id);
                let term = Term::from_field_text(self.fields.message_id, doc.message_id.as_str());
                writer.delete_term(term);
                writer.add_document(to_tantivy_doc(self.fields, doc))?;
            }
            writer.commit()?;
        }
        for doc in docs {
            live.pending_docs.insert(doc.message_id.clone(), doc);
        }
        live.last_write_at = Some(Instant::now());
        drop(live);

        self.live_reader.reload()?;
        Ok(())
    }

    /// Indexes a batch of documents directly into the encrypted on-disk vault tier and commits.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if writing or committing encrypted segments fails.
    pub fn index_batch_vault(&self, docs: &[IndexedEmailDoc]) -> Result<(), StoreError> {
        if docs.is_empty() {
            return Ok(());
        }
        let _guard = self
            .vault_write_lock
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        {
            let mut writer = self
                .vault_index
                .writer_with_num_threads(1, VAULT_WRITER_HEAP_BYTES)?;
            for doc in docs {
                let term = Term::from_field_text(self.fields.message_id, doc.message_id.as_str());
                writer.delete_term(term);
                writer.add_document(to_tantivy_doc(self.fields, doc))?;
            }
            writer.commit()?;
        }
        drop(_guard);
        self.vault_reader.reload()?;
        Ok(())
    }

    /// Marks `message_id` deleted in the live tier immediately and schedules vault deletion on flush.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if committing the live deletion fails.
    pub fn delete_document_live(&self, message_id: &MessageId) -> Result<(), StoreError> {
        let mut live = self
            .live_state
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        live.pending_docs.remove(message_id);
        live.deleted_ids.insert(message_id.clone());
        {
            let mut writer: IndexWriter<TantivyDocument> = self
                .live_index
                .writer_with_num_threads(1, LIVE_WRITER_HEAP_BYTES)?;
            let term = Term::from_field_text(self.fields.message_id, message_id.as_str());
            writer.delete_term(term);
            writer.commit()?;
        }
        live.last_write_at = Some(Instant::now());
        drop(live);

        self.live_reader.reload()?;
        Ok(())
    }

    /// Marks a batch of `message_ids` deleted in the live tier using a single Tantivy writer
    /// transaction and schedules their vault-tier removal on flush.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if committing the batched live deletions fails.
    pub fn delete_documents_live_batch(&self, message_ids: &[MessageId]) -> Result<(), StoreError> {
        if message_ids.is_empty() {
            return Ok(());
        }
        let mut live = self
            .live_state
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        {
            let mut writer: IndexWriter<TantivyDocument> = self
                .live_index
                .writer_with_num_threads(1, LIVE_WRITER_HEAP_BYTES)?;
            for message_id in message_ids {
                live.pending_docs.remove(message_id);
                live.deleted_ids.insert(message_id.clone());
                let term = Term::from_field_text(self.fields.message_id, message_id.as_str());
                writer.delete_term(term);
            }
            writer.commit()?;
        }
        live.last_write_at = Some(Instant::now());
        drop(live);

        self.live_reader.reload()?;
        Ok(())
    }

    /// Returns `true` if pending live changes have waited at least the configured debounce interval.
    ///
    /// # Panics
    ///
    /// Panics if the internal live search index lock has been poisoned by a prior panic.
    #[must_use]
    pub fn should_flush(&self) -> bool {
        let live = self
            .live_state
            .lock()
            .expect("live search state lock poisoned");
        (!live.pending_docs.is_empty() || !live.deleted_ids.is_empty())
            && live
                .last_write_at
                .is_some_and(|t| t.elapsed() >= self.debounce_window)
    }

    /// Flushes all pending live documents and deletions into [`EncryptedVaultDirectory`] and
    /// removes only the flushed entries from the live `RamDirectory` buffer so concurrent live
    /// writes remain intact.
    ///
    /// Returns the number of documents flushed (inserted + deleted).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if committing to the encrypted vault or live index fails.
    pub fn flush_live_to_vault(&self) -> Result<usize, StoreError> {
        let _vault_guard = self
            .vault_write_lock
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;

        // 1. Snapshot pending mutations without draining so concurrent searches stay consistent
        //    and a vault commit error never drops buffered mutations.
        let (flushed_docs, flushed_deletions): (Vec<IndexedEmailDoc>, Vec<MessageId>) = {
            let live = self
                .live_state
                .lock()
                .map_err(|_| StoreError::LockPoisoned)?;
            if live.pending_docs.is_empty() && live.deleted_ids.is_empty() {
                return Ok(0);
            }
            (
                live.pending_docs.values().cloned().collect(),
                live.deleted_ids.iter().cloned().collect(),
            )
        };

        let count = flushed_docs.len() + flushed_deletions.len();

        // 2. Commit snapshot to the encrypted vault tier and reload its reader.
        {
            let mut vwriter = self
                .vault_index
                .writer_with_num_threads(1, VAULT_WRITER_HEAP_BYTES)?;
            for del_id in &flushed_deletions {
                vwriter.delete_term(Term::from_field_text(
                    self.fields.message_id,
                    del_id.as_str(),
                ));
            }
            for doc in &flushed_docs {
                vwriter.delete_term(Term::from_field_text(
                    self.fields.message_id,
                    doc.message_id.as_str(),
                ));
                vwriter.add_document(to_tantivy_doc(self.fields, doc))?;
            }
            vwriter.commit()?;
        }
        self.vault_reader.reload()?;

        // 3. Re-acquire `live_state` and remove only entries that still match the flushed
        //    snapshot, preserving any newer concurrent live writes or updates.
        let mut live_deleted_any = false;
        {
            let mut live = self
                .live_state
                .lock()
                .map_err(|_| StoreError::LockPoisoned)?;
            let mut terms_to_delete: Vec<MessageId> = Vec::new();

            for doc in &flushed_docs {
                if live.pending_docs.get(&doc.message_id) == Some(doc) {
                    live.pending_docs.remove(&doc.message_id);
                    terms_to_delete.push(doc.message_id.clone());
                }
            }
            for del_id in &flushed_deletions {
                live.deleted_ids.remove(del_id);
            }

            if !terms_to_delete.is_empty() {
                let mut lwriter: IndexWriter<TantivyDocument> = self
                    .live_index
                    .writer_with_num_threads(1, LIVE_WRITER_HEAP_BYTES)?;
                for msg_id in &terms_to_delete {
                    lwriter.delete_term(Term::from_field_text(
                        self.fields.message_id,
                        msg_id.as_str(),
                    ));
                }
                lwriter.commit()?;
                live_deleted_any = true;
            }

            if live.pending_docs.is_empty() && live.deleted_ids.is_empty() {
                live.last_write_at = None;
            }
        }
        if live_deleted_any {
            self.live_reader.reload()?;
        }

        Ok(count)
    }

    /// Executes a structured or free-text query across both live and encrypted vault tiers.
    ///
    /// Deduplicates by [`MessageId`] (preferring fresher live-tier documents and hiding live
    /// deletions), returning up to `limit` hits ranked by score descending then date descending.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if query parsing or Tantivy search execution fails.
    pub fn search(&self, query_str: &str, limit: usize) -> Result<Vec<SearchHit>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let parsed = ParsedSearchQuery::parse(query_str);

        let (live_overrides, live_deletions) = {
            let live = self
                .live_state
                .lock()
                .map_err(|_| StoreError::LockPoisoned)?;
            (
                live.pending_docs.keys().cloned().collect::<HashSet<_>>(),
                live.deleted_ids.clone(),
            )
        };

        let mut merged =
            self.run_tiers_search(&parsed, limit, &live_overrides, &live_deletions, false)?;

        // Zero-hit typo recovery: when exact/prefix lookup finds nothing and the query carries
        // at least one >= 4 char token, automatically retry with Damerau-Levenshtein edit
        // distance 1 (`FuzzyTermQuery::new_prefix`) while preserving all structured filters.
        if merged.is_empty() && has_fuzzy_candidate(&parsed) {
            merged =
                self.run_tiers_search(&parsed, limit, &live_overrides, &live_deletions, true)?;
        }

        let mut results: Vec<SearchHit> = merged.into_values().collect();
        results.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.date_ms.cmp(&a.date_ms))
                .then_with(|| a.message_id.cmp(&b.message_id))
        });
        results.truncate(limit);
        Ok(results)
    }

    fn run_tiers_search(
        &self,
        parsed: &ParsedSearchQuery,
        limit: usize,
        live_overrides: &HashSet<MessageId>,
        live_deletions: &HashSet<MessageId>,
        fuzzy: bool,
    ) -> Result<HashMap<MessageId, SearchHit>, StoreError> {
        let mut merged: HashMap<MessageId, SearchHit> = HashMap::new();

        // 1. Query encrypted vault tier first.
        let vault_query = build_tantivy_query(&self.vault_index, self.fields, parsed, fuzzy)?;
        let vault_searcher = self.vault_reader.searcher();
        let vault_limit = limit
            .saturating_add(live_overrides.len() + live_deletions.len())
            .max(limit);
        let vault_hits = vault_searcher.search(
            &*vault_query,
            &TopDocs::with_limit(vault_limit).order_by_score(),
        )?;

        for (score, addr) in vault_hits {
            let doc: TantivyDocument = vault_searcher.doc(addr)?;
            if let Some(hit) = extract_hit(self.fields, &doc, score)
                && !live_deletions.contains(&hit.message_id)
                && !live_overrides.contains(&hit.message_id)
            {
                merged.insert(hit.message_id.clone(), hit);
            }
        }

        // 2. Query live RAM tier and overlay onto merged results only when pending docs exist.
        if !live_overrides.is_empty() {
            let live_query = build_tantivy_query(&self.live_index, self.fields, parsed, fuzzy)?;
            let live_searcher = self.live_reader.searcher();
            let live_hits =
                live_searcher.search(&*live_query, &TopDocs::with_limit(limit).order_by_score())?;

            for (score, addr) in live_hits {
                let doc: TantivyDocument = live_searcher.doc(addr)?;
                if let Some(hit) = extract_hit(self.fields, &doc, score)
                    && !live_deletions.contains(&hit.message_id)
                {
                    merged.insert(hit.message_id.clone(), hit);
                }
            }
        }

        Ok(merged)
    }

    /// Returns the Tantivy [`Schema`] used by both tiers.
    #[must_use]
    pub fn schema(&self) -> &Schema {
        &self.schema
    }
}

fn register_email_tokenizer(index: &Index) {
    // Allow tokens up to 256 bytes so UUIDs, SHA-256 digests, Message-IDs, and long compound words
    // remain searchable instead of being silently dropped at Tantivy's 40-byte default cutoff.
    let analyzer = TextAnalyzer::builder(SimpleTokenizer::default())
        .filter(RemoveLongFilter::limit(256))
        .filter(LowerCaser)
        .build();
    index.tokenizers().register("default", analyzer);
}

fn build_email_schema() -> (Schema, SearchFields) {
    let mut builder = Schema::builder();
    let message_id = builder.add_text_field("message_id", STRING | STORED);
    let thread_id = builder.add_text_field("thread_id", STRING | STORED);
    let account_id = builder.add_text_field("account_id", STRING | STORED);
    let from = builder.add_text_field("from", TEXT);
    let to = builder.add_text_field("to", TEXT);
    let subject = builder.add_text_field("subject", TEXT);
    let body = builder.add_text_field("body", TEXT);
    let date_ms = builder.add_i64_field("date_ms", INDEXED | FAST | STORED);
    let is_unread = builder.add_u64_field("is_unread", INDEXED | FAST);
    let is_flagged = builder.add_u64_field("is_flagged", INDEXED | FAST);
    let has_attachment = builder.add_u64_field("has_attachment", INDEXED | FAST);
    let schema = builder.build();
    let fields = SearchFields {
        message_id,
        thread_id,
        account_id,
        from,
        to,
        subject,
        body,
        date_ms,
        is_unread,
        is_flagged,
        has_attachment,
    };
    (schema, fields)
}

fn to_tantivy_doc(fields: SearchFields, item: &IndexedEmailDoc) -> TantivyDocument {
    let mut doc = TantivyDocument::default();
    doc.add_text(fields.message_id, item.message_id.as_str());
    doc.add_text(fields.thread_id, item.thread_id.as_str());
    doc.add_text(fields.account_id, item.account_id.as_str());
    doc.add_text(fields.from, &item.from);
    doc.add_text(fields.to, &item.to);
    doc.add_text(fields.subject, &item.subject);
    doc.add_text(fields.body, &item.body);
    doc.add_i64(fields.date_ms, item.date_ms);
    doc.add_u64(fields.is_unread, u64::from(item.is_unread));
    doc.add_u64(fields.is_flagged, u64::from(item.is_flagged));
    doc.add_u64(fields.has_attachment, u64::from(item.has_attachment));
    doc
}

fn extract_hit(fields: SearchFields, doc: &TantivyDocument, score: f32) -> Option<SearchHit> {
    let message_id = doc.get_first(fields.message_id)?.as_str()?.to_owned();
    let thread_id = doc.get_first(fields.thread_id)?.as_str()?.to_owned();
    let account_id = doc.get_first(fields.account_id)?.as_str()?.to_owned();
    let date_ms = doc.get_first(fields.date_ms)?.as_i64()?;
    Some(SearchHit {
        message_id: MessageId::new(message_id),
        thread_id: ThreadId::new(thread_id),
        account_id: AccountId::new(account_id),
        date_ms,
        score,
    })
}

fn has_fuzzy_candidate(parsed: &ParsedSearchQuery) -> bool {
    parsed
        .free_terms
        .iter()
        .chain(&parsed.from_terms)
        .chain(&parsed.to_terms)
        .chain(&parsed.subject_terms)
        .any(|raw| {
            let trimmed = raw.trim();
            !trimmed.starts_with('"')
                && trimmed.len() >= 4
                && trimmed
                    .split(|c: char| !c.is_alphanumeric())
                    .filter(|s| !s.is_empty())
                    .count()
                    == 1
        })
}

fn build_field_term_or_prefix_query(
    index: &Index,
    fields: &[Field],
    raw_term: &str,
    fuzzy: bool,
) -> Box<dyn Query> {
    let trimmed = raw_term.trim();
    let is_plain_word = trimmed.len() >= 2
        && !trimmed.starts_with('"')
        && trimmed
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'));
    if is_plain_word {
        let lower = trimmed.to_ascii_lowercase();
        let sub_tokens: Vec<&str> = lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect();
        if sub_tokens.len() == 1 {
            let tok = sub_tokens[0];
            let use_fuzzy = fuzzy && tok.len() >= 4;
            let use_prefix = tok.len() >= 3;
            let build_one = |field: Field| -> Box<dyn Query> {
                let term = Term::from_field_text(field, tok);
                if use_fuzzy {
                    Box::new(FuzzyTermQuery::new_prefix(term, 1, true))
                } else if use_prefix {
                    Box::new(PhrasePrefixQuery::new(vec![term]))
                } else {
                    Box::new(TermQuery::new(term, IndexRecordOption::WithFreqs))
                }
            };
            if fields.len() == 1 {
                return build_one(fields[0]);
            }
            let mut disjuncts: Vec<(Occur, Box<dyn Query>)> = Vec::with_capacity(fields.len());
            for &field in fields {
                disjuncts.push((Occur::Should, build_one(field)));
            }
            return Box::new(BooleanQuery::new(disjuncts));
        }
    }
    let mut qp = QueryParser::for_index(index, fields.to_vec());
    qp.set_conjunction_by_default();
    let (q, _) = qp.parse_query_lenient(trimmed);
    q
}

fn build_tantivy_query(
    index: &Index,
    fields: SearchFields,
    parsed: &ParsedSearchQuery,
    fuzzy: bool,
) -> Result<Box<dyn Query>, StoreError> {
    let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();

    for term in &parsed.from_terms {
        clauses.push((
            Occur::Must,
            build_field_term_or_prefix_query(index, &[fields.from], term, fuzzy),
        ));
    }

    for term in &parsed.to_terms {
        clauses.push((
            Occur::Must,
            build_field_term_or_prefix_query(index, &[fields.to], term, fuzzy),
        ));
    }

    for term in &parsed.subject_terms {
        clauses.push((
            Occur::Must,
            build_field_term_or_prefix_query(index, &[fields.subject], term, fuzzy),
        ));
    }

    if let Some(has_att) = parsed.has_attachment {
        let q = TermQuery::new(
            Term::from_field_u64(fields.has_attachment, u64::from(has_att)),
            IndexRecordOption::Basic,
        );
        clauses.push((Occur::Must, Box::new(q)));
    }

    if let Some(unread) = parsed.is_unread {
        let q = TermQuery::new(
            Term::from_field_u64(fields.is_unread, u64::from(unread)),
            IndexRecordOption::Basic,
        );
        clauses.push((Occur::Must, Box::new(q)));
    }

    if let Some(flagged) = parsed.is_flagged {
        let q = TermQuery::new(
            Term::from_field_u64(fields.is_flagged, u64::from(flagged)),
            IndexRecordOption::Basic,
        );
        clauses.push((Occur::Must, Box::new(q)));
    }

    if parsed.after_ms.is_some() || parsed.before_ms.is_some() {
        let lower = match parsed.after_ms {
            Some(ms) => Bound::Included(Term::from_field_i64(fields.date_ms, ms)),
            None => Bound::Unbounded,
        };
        let upper = match parsed.before_ms {
            Some(ms) => Bound::Excluded(Term::from_field_i64(fields.date_ms, ms)),
            None => Bound::Unbounded,
        };
        clauses.push((Occur::Must, Box::new(RangeQuery::new(lower, upper))));
    }

    if !parsed.free_terms.is_empty() {
        let search_fields = [fields.subject, fields.from, fields.to, fields.body];
        for term in &parsed.free_terms {
            clauses.push((
                Occur::Must,
                build_field_term_or_prefix_query(index, &search_fields, term, fuzzy),
            ));
        }
    }

    if clauses.is_empty() {
        Ok(Box::new(AllQuery))
    } else if clauses.len() == 1 {
        Ok(clauses.remove(0).1)
    } else {
        Ok(Box::new(BooleanQuery::new(clauses)))
    }
}

fn tokenize_query(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn parse_date_start_ms(raw: &str) -> Option<i64> {
    let date = NaiveDate::parse_from_str(raw.trim(), "%Y-%m-%d").ok()?;
    let dt = date.and_hms_opt(0, 0, 0)?;
    Some(Utc.from_utc_datetime(&dt).timestamp_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ecclesiamail_core::AccountId;
    use ecclesiamail_crypto::SecretKeyBytes;

    #[test]
    fn batch_live_index_and_prefix_search_match_immediately() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let enc_key = SecretKeyBytes::from_bytes([7u8; 32]);
        let mac_key = SecretKeyBytes::from_bytes([9u8; 32]);
        let enc_dir = EncryptedVaultDirectory::open(tmp.path(), &enc_key, &mac_key, 64)
            .expect("open encrypted dir");
        let search = DualTierSearch::open(enc_dir).expect("open dual tier search");

        let docs = vec![
            IndexedEmailDoc {
                message_id: MessageId::new("m-1"),
                thread_id: ThreadId::new("t-1"),
                account_id: AccountId::new("acc-1"),
                from: "Rosemary Siemens <rosemary@mailchimpapp.com>".to_owned(),
                to: "abel.okojunu@yahoo.com".to_owned(),
                subject: "Happy New Year from our family of five!".to_owned(),
                body: "Sunday Hymn Serenade newsletter edition".to_owned(),
                date_ms: 1_700_000_000_000,
                is_unread: true,
                is_flagged: false,
                has_attachment: false,
            },
            IndexedEmailDoc {
                message_id: MessageId::new("m-2"),
                thread_id: ThreadId::new("t-2"),
                account_id: AccountId::new("acc-1"),
                from: "Billing <billing@acme.example>".to_owned(),
                to: "abel.okojunu@yahoo.com".to_owned(),
                subject: "Invoice #4821 ready".to_owned(),
                body: "Download your quarterly receipt".to_owned(),
                date_ms: 1_700_000_010_000,
                is_unread: false,
                is_flagged: true,
                has_attachment: true,
            },
        ];
        search
            .index_documents_live_batch(docs)
            .expect("batch live index succeeds");

        // Instant prefix search must match partial words without waiting for complete tokens.
        let hits_prefix = search.search("rosem", 10).expect("prefix search");
        assert_eq!(hits_prefix.len(), 1);
        assert_eq!(hits_prefix[0].thread_id, ThreadId::new("t-1"));

        let hits_from = search.search("from:rosem", 10).expect("from prefix");
        assert_eq!(hits_from.len(), 1);
        assert_eq!(hits_from[0].thread_id, ThreadId::new("t-1"));

        let hits_subj = search.search("invoi", 10).expect("subject prefix");
        assert_eq!(hits_subj.len(), 1);
        assert_eq!(hits_subj[0].thread_id, ThreadId::new("t-2"));

        // Short (< 3 char) terms use exact TermQuery matching, while >= 3 char terms match exact + prefix.
        let hits_exact_long = search.search("invoice", 10).expect("exact long search");
        assert_eq!(hits_exact_long.len(), 1);
        assert_eq!(hits_exact_long[0].thread_id, ThreadId::new("t-2"));

        let hits_short_exact = search.search("of", 10).expect("short exact term");
        assert_eq!(hits_short_exact.len(), 1);
        assert_eq!(hits_short_exact[0].thread_id, ThreadId::new("t-1"));

        let hits_short_no_prefix = search.search("ro", 10).expect("short term no prefix");
        assert!(hits_short_no_prefix.is_empty());

        // Flushing live tier empties pending_docs; subsequent search skips live tier and hits vault tier.
        let flushed = search.flush_live_to_vault().expect("flush live to vault");
        assert_eq!(flushed, 2);
        let vault_hits = search
            .search("rosem", 10)
            .expect("vault search after flush");
        assert_eq!(vault_hits.len(), 1);
        assert_eq!(vault_hits[0].thread_id, ThreadId::new("t-1"));

        // Automatic Damerau-Levenshtein fuzzy typo fallback recovers transposed letters while
        // keeping genuinely nonexistent queries empty.
        let typo_hits = search.search("reciept", 10).expect("fuzzy typo search");
        assert_eq!(typo_hits.len(), 1);
        assert_eq!(typo_hits[0].thread_id, ThreadId::new("t-2"));

        let missing_hits = search
            .search("nonexistent-needle-xyz", 10)
            .expect("nonexistent query");
        assert!(missing_hits.is_empty());
    }
}
