//! Enhanced JWZ threading DAG with cycle breaking and Disjoint-Set Union merging.
//!
//! Combines RFC 5256 / JWZ reference-chain graph assembly with:
//! - multilingual reply/forward subject normalization (`Re:`, `Fwd:`, `Aw:`, `Sv:`, `Odp:`, `Re[2]:`, etc.),
//! - deterministic `synth:<sha256>` fallback identifiers when `Message-ID` is absent,
//! - cycle detection that breaks directed parent cycles at the newest message timestamp,
//! - union-by-rank Disjoint-Set Union clustering, and
//! - subject-based fallback merging constrained to a 14-day temporal gap and participant overlap.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{CanonicalMessageId, MessageId, ThreadId};

/// Maximum temporal gap (14 days in milliseconds) allowed for subject-based thread merging.
pub const SUBJECT_MERGE_WINDOW_MS: i64 = 14 * 24 * 60 * 60 * 1_000;

/// Minimal header metadata required to place a message into a [`ThreadGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadableHeader {
    /// Local message identifier.
    pub message_id: MessageId,
    /// Canonical RFC 5322 `Message-ID` or deterministic `synth:<sha256>`.
    pub canonical_msg_id: CanonicalMessageId,
    /// Optional raw `In-Reply-To` header value.
    pub in_reply_to: Option<String>,
    /// Ordered raw `References` header values (oldest to newest).
    pub references: Vec<String>,
    /// Raw decoded subject line.
    pub subject: String,
    /// Sender bare email address.
    pub from: String,
    /// All participant addresses (`From`, `To`, `Cc`) used for subject-merge overlap checks.
    pub participants: Vec<String>,
    /// Message timestamp in Unix milliseconds.
    pub date_ms: i64,
}

/// One node in the JWZ parent-child threading DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadNode {
    /// Canonical message identifier for this node.
    pub canonical_id: CanonicalMessageId,
    /// Present when this node corresponds to an actual hydrated message; `None` for phantom references.
    pub message_id: Option<MessageId>,
    /// Parent node canonical identifier after cycle breaking.
    pub parent: Option<CanonicalMessageId>,
    /// Direct child canonical identifiers in deterministic order.
    pub children: Vec<CanonicalMessageId>,
    /// Timestamp of the message if hydrated.
    pub date_ms: Option<i64>,
}

/// Resulting conversation cluster emitted by [`ThreadGraph::build`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadCluster {
    /// Deterministic thread identifier derived from the cluster's root canonical ID.
    pub thread_id: ThreadId,
    /// Root canonical identifiers of the cluster's DAG component(s).
    pub root_ids: Vec<CanonicalMessageId>,
    /// Hydrated message identifiers ordered chronologically (`date_ms` ascending).
    pub message_ids: Vec<MessageId>,
    /// Normalized subject shared by the thread.
    pub normalized_subject: String,
    /// Timestamp of the newest message in the thread (Unix milliseconds).
    pub latest_date_ms: i64,
}

/// Union-by-rank Disjoint-Set Union structure with path compression.
#[derive(Debug, Clone)]
pub struct DisjointSet {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl DisjointSet {
    /// Allocates a disjoint-set forest with `len` singleton elements `0..len`.
    #[must_use]
    pub fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            rank: vec![0; len],
        }
    }

    /// Returns the number of elements managed by this structure.
    #[must_use]
    pub fn len(&self) -> usize {
        self.parent.len()
    }

    /// Returns `true` if this structure manages zero elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parent.is_empty()
    }

    /// Finds the canonical root representative for `x` using path compression.
    pub fn find(&mut self, mut x: usize) -> usize {
        let mut root = x;
        while self.parent[root] != root {
            root = self.parent[root];
        }
        while self.parent[x] != root {
            let next = self.parent[x];
            self.parent[x] = root;
            x = next;
        }
        root
    }

    /// Merges the sets containing `a` and `b` using union-by-rank.
    ///
    /// Returns `true` if the two elements belonged to different sets prior to the merge.
    pub fn union(&mut self, a: usize, b: usize) -> bool {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return false;
        }
        match self.rank[ra].cmp(&self.rank[rb]) {
            std::cmp::Ordering::Less => {
                self.parent[ra] = rb;
            }
            std::cmp::Ordering::Greater => {
                self.parent[rb] = ra;
            }
            std::cmp::Ordering::Equal => {
                self.parent[rb] = ra;
                self.rank[ra] = self.rank[ra].saturating_add(1);
            }
        }
        true
    }

    /// Returns `true` if `a` and `b` currently belong to the same set.
    pub fn same_set(&mut self, a: usize, b: usize) -> bool {
        self.find(a) == self.find(b)
    }
}

/// Built conversation threading graph and clusters.
#[derive(Debug, Clone)]
pub struct ThreadGraph {
    nodes: HashMap<CanonicalMessageId, ThreadNode>,
    clusters: Vec<ThreadCluster>,
    msg_to_thread: HashMap<MessageId, ThreadId>,
    cycle_breaks: usize,
}

impl ThreadGraph {
    /// Builds a deterministic [`ThreadGraph`] from a slice of [`ThreadableHeader`] records.
    #[must_use]
    pub fn build(headers: &[ThreadableHeader]) -> Self {
        if headers.is_empty() {
            return Self {
                nodes: HashMap::new(),
                clusters: Vec::new(),
                msg_to_thread: HashMap::new(),
                cycle_breaks: 0,
            };
        }

        // Map every canonical ID (including phantom parent references) to a dense index.
        let mut id_to_idx: HashMap<CanonicalMessageId, usize> = HashMap::new();
        let mut idx_to_id: Vec<CanonicalMessageId> = Vec::new();
        let mut header_by_idx: Vec<Option<usize>> = Vec::new();

        let ensure_node = |id: CanonicalMessageId,
                           id_to_idx: &mut HashMap<CanonicalMessageId, usize>,
                           idx_to_id: &mut Vec<CanonicalMessageId>,
                           header_by_idx: &mut Vec<Option<usize>>|
         -> usize {
            if let Some(&idx) = id_to_idx.get(&id) {
                idx
            } else {
                let idx = idx_to_id.len();
                idx_to_id.push(id.clone());
                id_to_idx.insert(id, idx);
                header_by_idx.push(None);
                idx
            }
        };

        let mut header_node_indices = Vec::with_capacity(headers.len());
        for (h_idx, header) in headers.iter().enumerate() {
            let canonical = normalize_raw_id(header.canonical_msg_id.as_str())
                .unwrap_or_else(|| header.canonical_msg_id.clone());
            let node_idx = ensure_node(
                canonical,
                &mut id_to_idx,
                &mut idx_to_id,
                &mut header_by_idx,
            );
            header_by_idx[node_idx] = Some(h_idx);
            header_node_indices.push(node_idx);
        }

        // Register all referenced parent IDs in deterministic order before building edges.
        let mut parent_of: Vec<Option<usize>> = vec![None; idx_to_id.len()];

        for (h_idx, header) in headers.iter().enumerate() {
            let msg_idx = header_node_indices[h_idx];
            let mut chain: Vec<usize> = Vec::with_capacity(header.references.len() + 1);

            for raw_ref in &header.references {
                if let Some(cid) = normalize_raw_id(raw_ref) {
                    let ref_idx =
                        ensure_node(cid, &mut id_to_idx, &mut idx_to_id, &mut header_by_idx);
                    if parent_of.len() < idx_to_id.len() {
                        parent_of.resize(idx_to_id.len(), None);
                    }
                    if chain.last().copied() != Some(ref_idx) {
                        chain.push(ref_idx);
                    }
                }
            }

            if let Some(raw_irt) = &header.in_reply_to
                && let Some(cid) = normalize_raw_id(raw_irt)
            {
                let irt_idx = ensure_node(cid, &mut id_to_idx, &mut idx_to_id, &mut header_by_idx);
                if parent_of.len() < idx_to_id.len() {
                    parent_of.resize(idx_to_id.len(), None);
                }
                if chain.last().copied() != Some(irt_idx) {
                    chain.push(irt_idx);
                }
            }

            // Link consecutive reference chain entries if child does not already have a parent.
            for pair in chain.windows(2) {
                let p = pair[0];
                let c = pair[1];
                if p != c && parent_of[c].is_none() {
                    parent_of[c] = Some(p);
                }
            }

            // Link the message itself to the last valid reference that is not itself.
            if let Some(&direct_parent) = chain.iter().rev().find(|&&cand| cand != msg_idx) {
                parent_of[msg_idx] = Some(direct_parent);
            }
        }

        // Break every directed cycle in `parent_of` at the node with the newest timestamp.
        let cycle_breaks = break_parent_cycles(&mut parent_of, &header_by_idx, headers, &idx_to_id);

        // Union-by-rank DSU over all surviving parent-child edges.
        let mut dsu = DisjointSet::new(idx_to_id.len());
        for (child, maybe_parent) in parent_of.iter().enumerate() {
            if let Some(parent) = maybe_parent {
                dsu.union(child, *parent);
            }
        }

        // Subject-based fallback merge: non-empty normalized subject, <= 14-day gap,
        // and non-empty participant address intersection.
        merge_by_subject_window_and_participants(&mut dsu, headers, &header_node_indices);

        // Build child lists deterministically.
        let mut children_of: Vec<Vec<usize>> = vec![Vec::new(); idx_to_id.len()];
        for (child, maybe_parent) in parent_of.iter().enumerate() {
            if let Some(parent) = maybe_parent {
                children_of[*parent].push(child);
            }
        }
        for kids in &mut children_of {
            kids.sort_by(|&a, &b| {
                let da = header_by_idx[a].map_or(i64::MAX, |hi| headers[hi].date_ms);
                let db = header_by_idx[b].map_or(i64::MAX, |hi| headers[hi].date_ms);
                da.cmp(&db).then_with(|| idx_to_id[a].cmp(&idx_to_id[b]))
            });
        }

        // Populate ThreadNode map.
        let mut nodes = HashMap::with_capacity(idx_to_id.len());
        for idx in 0..idx_to_id.len() {
            let h_opt = header_by_idx[idx].map(|hi| &headers[hi]);
            let node = ThreadNode {
                canonical_id: idx_to_id[idx].clone(),
                message_id: h_opt.map(|h| h.message_id.clone()),
                parent: parent_of[idx].map(|p| idx_to_id[p].clone()),
                children: children_of[idx]
                    .iter()
                    .map(|&c| idx_to_id[c].clone())
                    .collect(),
                date_ms: h_opt.map(|h| h.date_ms),
            };
            nodes.insert(idx_to_id[idx].clone(), node);
        }

        // Group hydrated headers by final DSU representative.
        let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (h_idx, &node_idx) in header_node_indices.iter().enumerate() {
            let rep = dsu.find(node_idx);
            grouped.entry(rep).or_default().push(h_idx);
        }

        // Also gather roots (nodes without parents) per DSU representative.
        let mut roots_by_rep: HashMap<usize, Vec<usize>> = HashMap::new();
        for (idx, parent) in parent_of.iter().enumerate().take(idx_to_id.len()) {
            if parent.is_none() {
                let rep = dsu.find(idx);
                roots_by_rep.entry(rep).or_default().push(idx);
            }
        }

        let mut clusters = Vec::with_capacity(grouped.len());
        let mut msg_to_thread = HashMap::with_capacity(headers.len());

        for (rep, mut member_headers) in grouped {
            member_headers.sort_by(|&a, &b| {
                headers[a]
                    .date_ms
                    .cmp(&headers[b].date_ms)
                    .then_with(|| {
                        headers[a]
                            .canonical_msg_id
                            .cmp(&headers[b].canonical_msg_id)
                    })
                    .then_with(|| headers[a].message_id.cmp(&headers[b].message_id))
            });

            let mut root_indices = roots_by_rep.remove(&rep).unwrap_or_default();
            root_indices.sort_by(|&a, &b| {
                let da = header_by_idx[a].map_or(i64::MIN, |hi| headers[hi].date_ms);
                let db = header_by_idx[b].map_or(i64::MIN, |hi| headers[hi].date_ms);
                da.cmp(&db).then_with(|| idx_to_id[a].cmp(&idx_to_id[b]))
            });

            let root_ids: Vec<CanonicalMessageId> =
                root_indices.iter().map(|&r| idx_to_id[r].clone()).collect();

            let anchor_seed = root_ids
                .first()
                .map(CanonicalMessageId::as_str)
                .or_else(|| {
                    member_headers
                        .first()
                        .map(|&hi| headers[hi].canonical_msg_id.as_str())
                })
                .unwrap_or("empty");
            let thread_id = derive_thread_id(anchor_seed);

            let normalized_subject = member_headers
                .iter()
                .map(|&hi| normalize_subject(&headers[hi].subject))
                .find(|s| !s.is_empty())
                .unwrap_or_default();

            let latest_date_ms = member_headers
                .iter()
                .map(|&hi| headers[hi].date_ms)
                .max()
                .unwrap_or(0);

            let mut message_ids = Vec::with_capacity(member_headers.len());
            for hi in member_headers {
                let mid = headers[hi].message_id.clone();
                msg_to_thread.insert(mid.clone(), thread_id.clone());
                message_ids.push(mid);
            }

            clusters.push(ThreadCluster {
                thread_id,
                root_ids,
                message_ids,
                normalized_subject,
                latest_date_ms,
            });
        }

        clusters.sort_by(|a, b| {
            b.latest_date_ms
                .cmp(&a.latest_date_ms)
                .then_with(|| a.thread_id.cmp(&b.thread_id))
        });

        Self {
            nodes,
            clusters,
            msg_to_thread,
            cycle_breaks,
        }
    }

    /// Returns all computed thread clusters sorted by newest activity descending.
    #[must_use]
    pub fn clusters(&self) -> &[ThreadCluster] {
        &self.clusters
    }

    /// Looks up the assigned [`ThreadId`] for a hydrated [`MessageId`].
    #[must_use]
    pub fn thread_for_message(&self, message_id: &MessageId) -> Option<&ThreadId> {
        self.msg_to_thread.get(message_id)
    }

    /// Looks up a DAG node by its [`CanonicalMessageId`].
    #[must_use]
    pub fn node(&self, canonical_id: &CanonicalMessageId) -> Option<&ThreadNode> {
        self.nodes.get(canonical_id)
    }

    /// Returns the number of malformed reference cycles broken during construction.
    #[must_use]
    pub const fn cycle_breaks(&self) -> usize {
        self.cycle_breaks
    }
}

/// Normalizes a raw email subject line by stripping multilingual reply/forward prefixes
/// and collapsing whitespace.
///
/// Handles case-insensitive prefixes such as `Re:`, `Fwd:`, `Fw:`, `Aw:`, `Sv:`, `Odp:`,
/// `Vs:`, `Antw:`, `TR:`, `WG:`, `Enc:`, `Rv:`, `Res:`, `Ynt:`, `Svar:`, numbered variants
/// like `Re[2]:` or `Re(3):`, CJK reply/forward prefixes, and `[Fwd: ...]`.
#[must_use]
pub fn normalize_subject(subject: &str) -> String {
    let mut current = collapse_whitespace(subject);

    loop {
        // Unwrap outer `[Fwd: ...]` envelope if present.
        if let Some(inner) = strip_bracket_fwd(&current) {
            current = collapse_whitespace(inner);
            continue;
        }

        if let Some(rest) = strip_leading_reply_or_fwd_prefix(&current) {
            current = collapse_whitespace(rest);
            continue;
        }

        break;
    }

    current
}

/// Computes a canonical message identifier from an optional RFC 5322 `Message-ID` header.
///
/// When `raw_message_id` is absent or empty after stripping angle brackets and whitespace,
/// produces a deterministic `synth:<sha256>` identifier hashed from normalized sender,
/// timestamp, and normalized subject.
#[must_use]
pub fn canonical_message_id(
    raw_message_id: Option<&str>,
    from: &str,
    date_ms: i64,
    subject: &str,
) -> CanonicalMessageId {
    if let Some(raw) = raw_message_id
        && let Some(clean) = normalize_raw_id(raw)
    {
        return clean;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"ecclesiamail:synth-msgid:v1\0");
    hasher.update(from.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\x1f");
    hasher.update(date_ms.to_be_bytes());
    hasher.update(b"\x1f");
    hasher.update(normalize_subject(subject).to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    CanonicalMessageId::new(format!("synth:{}", hex_lower(&digest)))
}

fn derive_thread_id(anchor_canonical_id: &str) -> ThreadId {
    let mut hasher = Sha256::new();
    hasher.update(b"ecclesiamail:thread-id:v1\0");
    hasher.update(anchor_canonical_id.as_bytes());
    let digest = hasher.finalize();
    // 16 bytes (32 lowercase hex chars) provides 128-bit collision resistance in compact form.
    ThreadId::new(format!("thr_{}", hex_lower(&digest[..16])))
}

fn normalize_raw_id(raw: &str) -> Option<CanonicalMessageId> {
    let stripped = raw
        .trim()
        .trim_matches(|c: char| c == '<' || c == '>' || c.is_whitespace());
    if stripped.is_empty() {
        None
    } else {
        Some(CanonicalMessageId::new(stripped.to_owned()))
    }
}

fn break_parent_cycles(
    parent_of: &mut [Option<usize>],
    header_by_idx: &[Option<usize>],
    headers: &[ThreadableHeader],
    idx_to_id: &[CanonicalMessageId],
) -> usize {
    let n = parent_of.len();
    // 0 = unvisited, 1 = on current path, 2 = completely validated acyclic
    let mut state = vec![0u8; n];
    let mut breaks = 0usize;

    for start in 0..n {
        if state[start] != 0 {
            continue;
        }
        let mut path: Vec<usize> = Vec::new();
        let mut pos_in_path: HashMap<usize, usize> = HashMap::new();
        let mut cur = start;

        loop {
            if state[cur] == 2 {
                break;
            }
            if let Some(&cycle_start) = pos_in_path.get(&cur) {
                // Found a directed cycle consisting of `path[cycle_start..]`.
                // Break the parent pointer of the node with the newest timestamp
                // (tie-broken by largest canonical ID for determinism).
                let cycle_slice = &path[cycle_start..];
                if let Some(&victim) = cycle_slice.iter().max_by(|&&a, &&b| {
                    let da = header_by_idx[a].map_or(i64::MIN, |hi| headers[hi].date_ms);
                    let db = header_by_idx[b].map_or(i64::MIN, |hi| headers[hi].date_ms);
                    da.cmp(&db).then_with(|| idx_to_id[a].cmp(&idx_to_id[b]))
                }) {
                    parent_of[victim] = None;
                    breaks += 1;
                }
                break;
            }
            state[cur] = 1;
            pos_in_path.insert(cur, path.len());
            path.push(cur);

            match parent_of[cur] {
                Some(next) => cur = next,
                None => break,
            }
        }

        for node in path {
            state[node] = 2;
        }
    }

    breaks
}

struct ComponentSummary {
    rep: usize,
    min_date_ms: i64,
    max_date_ms: i64,
    participants: HashSet<String>,
}

fn merge_by_subject_window_and_participants(
    dsu: &mut DisjointSet,
    headers: &[ThreadableHeader],
    header_node_indices: &[usize],
) {
    // Collect per-DSU-component metadata grouped by lowercased non-empty normalized subject.
    let mut by_subject: BTreeMap<String, BTreeMap<usize, ComponentSummary>> = BTreeMap::new();

    for (h_idx, header) in headers.iter().enumerate() {
        let norm = normalize_subject(&header.subject);
        if norm.is_empty() {
            continue;
        }
        let subject_key = norm.to_ascii_lowercase();
        let rep = dsu.find(header_node_indices[h_idx]);

        let entry = by_subject
            .entry(subject_key)
            .or_default()
            .entry(rep)
            .or_insert_with(|| ComponentSummary {
                rep,
                min_date_ms: header.date_ms,
                max_date_ms: header.date_ms,
                participants: HashSet::new(),
            });

        entry.min_date_ms = entry.min_date_ms.min(header.date_ms);
        entry.max_date_ms = entry.max_date_ms.max(header.date_ms);

        let from_norm = header.from.trim().to_ascii_lowercase();
        if !from_norm.is_empty() {
            entry.participants.insert(from_norm);
        }
        for p in &header.participants {
            let pn = p.trim().to_ascii_lowercase();
            if !pn.is_empty() {
                entry.participants.insert(pn);
            }
        }
    }

    for (_, components_map) in by_subject {
        if components_map.len() < 2 {
            continue;
        }
        let mut ordered: Vec<ComponentSummary> = components_map.into_values().collect();
        ordered.sort_by(|a, b| {
            a.min_date_ms
                .cmp(&b.min_date_ms)
                .then_with(|| a.rep.cmp(&b.rep))
        });

        // Active merged groups for this subject, tracking merged date span & participants.
        let mut active: Vec<ComponentSummary> = Vec::with_capacity(ordered.len());

        for comp in ordered {
            let mut merged_into: Option<usize> = None;
            for (idx, existing) in active.iter().enumerate() {
                let gap = interval_gap_ms(
                    existing.min_date_ms,
                    existing.max_date_ms,
                    comp.min_date_ms,
                    comp.max_date_ms,
                );
                if gap <= SUBJECT_MERGE_WINDOW_MS
                    && has_participant_overlap(&existing.participants, &comp.participants)
                {
                    merged_into = Some(idx);
                    break;
                }
            }

            if let Some(target_idx) = merged_into {
                let target = &mut active[target_idx];
                dsu.union(target.rep, comp.rep);
                target.rep = dsu.find(target.rep);
                target.min_date_ms = target.min_date_ms.min(comp.min_date_ms);
                target.max_date_ms = target.max_date_ms.max(comp.max_date_ms);
                target.participants.extend(comp.participants);
            } else {
                active.push(comp);
            }
        }
    }
}

fn interval_gap_ms(min_a: i64, max_a: i64, min_b: i64, max_b: i64) -> i64 {
    if max_a < min_b {
        min_b.saturating_sub(max_a)
    } else if max_b < min_a {
        min_a.saturating_sub(max_b)
    } else {
        0
    }
}

fn has_participant_overlap(a: &HashSet<String>, b: &HashSet<String>) -> bool {
    if a.len() <= b.len() {
        a.iter().any(|p| b.contains(p))
    } else {
        b.iter().any(|p| a.contains(p))
    }
}

fn collapse_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_was_space = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn strip_bracket_fwd(s: &str) -> Option<&str> {
    if !s.starts_with('[') || !s.ends_with(']') {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let inner_trim = inner.trim();
    let lower_prefix: String = inner_trim
        .chars()
        .take(4)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_prefix == "fwd:" {
        Some(&inner_trim[4..])
    } else if lower_prefix.starts_with("fw:") {
        Some(&inner_trim[3..])
    } else {
        None
    }
}

fn strip_leading_reply_or_fwd_prefix(s: &str) -> Option<&str> {
    // Check CJK prefixes first (`回复:`, `转发:`, `答复:`, fullwidth or ASCII colon).
    for cjk in [
        "回复:",
        "回复：",
        "转发:",
        "转发：",
        "答复:",
        "答复：",
        "轉寄:",
        "轉寄：",
    ] {
        if let Some(rest) = s.strip_prefix(cjk) {
            return Some(rest);
        }
    }

    // Match ASCII prefix token, optional `[digits]` or `(digits)`, followed by `:` or `：`.
    const PREFIXES: &[&str] = &[
        "antw", "svar", "fwd", "odp", "res", "ynt", "enc", "re", "fw", "aw", "sv", "vs", "tr",
        "wg", "rv", "r",
    ];

    let bytes = s.as_bytes();
    let mut token_end = 0usize;
    while token_end < bytes.len() && bytes[token_end].is_ascii_alphabetic() {
        token_end += 1;
    }
    if token_end == 0 {
        return None;
    }

    let token_lower = s[..token_end].to_ascii_lowercase();
    if !PREFIXES.contains(&token_lower.as_str()) {
        return None;
    }

    let mut rest = &s[token_end..];
    rest = rest.trim_start();

    // Optional count qualifier like `[2]` or `(3)` or `^2`.
    if let Some(after_open) = rest.strip_prefix('[') {
        let digits = after_open.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && after_open[digits..].starts_with(']') {
            rest = after_open[digits + 1..].trim_start();
        }
    } else if let Some(after_open) = rest.strip_prefix('(') {
        let digits = after_open.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && after_open[digits..].starts_with(')') {
            rest = after_open[digits + 1..].trim_start();
        }
    } else if let Some(after_caret) = rest.strip_prefix('^') {
        let digits = after_caret.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            rest = after_caret[digits..].trim_start();
        }
    }

    if let Some(after_colon) = rest.strip_prefix(':') {
        return Some(after_colon);
    }
    if let Some(after_fullwidth) = rest.strip_prefix('：') {
        return Some(after_fullwidth);
    }

    None
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
