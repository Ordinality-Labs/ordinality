//! Bounded persistent local `ObjectId -> TreeStats` index at
//! `.ord/tree-stats.cache`.
//!
//! This file is strictly a non-authoritative derived cache: it may be deleted
//! or corrupted at any time without data loss, and any read, version,
//! checksum, or budget-range error degrades cleanly to an empty index and
//! on-demand recomputation.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::repo::Repo;
use crate::temp_name::{create_prefixed_temp_file, TREE_STATS_CACHE_TEMP_PREFIX};
use crate::wc::tree_snapshot::BoundedLruMap;

use super::stats_journal::{
    decode_records_payload, encode_record, journal_path_for, parse_base_bytes, replay_journal_into,
    try_append_journal, STATS_JOURNAL_HEADER_LEN, TREE_STATS_CACHE_JOURNAL_FILE,
};
use super::{SubtreeConflictSummary, TreeCache, TreeStats, MAX_DEPTH, MAX_ENTRIES, MAX_PATH_BYTES};

/// File name of the local `TreeStats` index inside `.ord/`.
pub(crate) const TREE_STATS_CACHE_FILE: &str = "tree-stats.cache";

/// Maximum number of `(ObjectId, TreeStats)` entries persisted on disk.
pub(crate) const MAX_PERSISTED_TREE_STATS_ENTRIES: usize = 65_536;

/// Magic header and schema version for `.ord/tree-stats.cache`.
pub(super) const STATS_INDEX_MAGIC: &[u8; 8] = b"ORDTST\x00\x03";

/// Persisted subtree conflict state stored alongside [`TreeStats`] in
/// `.ord/tree-stats.cache`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ConflictState {
    #[default]
    Unknown,
    Clean,
    Conflicted,
}

/// Three-valued subtree conflict state tracked by tree writers and walkers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::wc) enum SubtreeConflictState {
    Clean,
    Conflicted,
    Unknown,
}

impl SubtreeConflictState {
    /// Combines two conflict states (`Conflicted` > `Unknown` > `Clean`).
    pub(in crate::wc) fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Conflicted, _) | (_, Self::Conflicted) => Self::Conflicted,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Clean, Self::Clean) => Self::Clean,
        }
    }
}

/// Verified [`TreeStats`] paired with its persisted subtree conflict state for
/// deferred `.ord/tree-stats.cache` writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeStatsRecord {
    pub(super) stats: TreeStats,
    pub(super) conflict: ConflictState,
}

/// Upper bound on combined `.ord/tree-stats.cache` and
/// `.ord/tree-stats.cache.journal` bytes read into memory (16 MiB).
pub(super) const MAX_STATS_INDEX_BYTES: u64 = 16 * 1024 * 1024;

impl TreeStats {
    /// Constructs a [`TreeStats`] from raw counts after verifying that they
    /// satisfy [`MAX_ENTRIES`], [`MAX_PATH_BYTES`], and [`MAX_DEPTH`].
    pub fn from_verified_parts(
        entries: usize,
        path_bytes: usize,
        max_depth: usize,
    ) -> Option<Self> {
        Self::from_verified_parts_with_exact(entries, path_bytes, max_depth, true)
    }

    /// Constructs a [`TreeStats`] from raw counts and exactness flag after
    /// verifying that they satisfy [`MAX_ENTRIES`], [`MAX_PATH_BYTES`], and
    /// [`MAX_DEPTH`].
    pub(crate) fn from_verified_parts_with_exact(
        entries: usize,
        path_bytes: usize,
        max_depth: usize,
        max_depth_exact: bool,
    ) -> Option<Self> {
        if entries > MAX_ENTRIES || path_bytes > MAX_PATH_BYTES || max_depth >= MAX_DEPTH {
            return None;
        }
        Some(Self {
            entries,
            path_bytes,
            max_depth,
            max_depth_exact: max_depth_exact || max_depth == 0,
        })
    }
}

/// Computes exact [`TreeStats`] from a strictly ascending sequence of leaf
/// `/`-separated paths (containing no empty directories and no directory leaf
/// entries) in O(total path bytes) with zero store reads.
pub fn tree_stats_from_sorted_leaf_paths<'a>(
    paths: impl IntoIterator<Item = &'a [u8]>,
) -> Result<TreeStats, CliError> {
    let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
    let mut entries = 0usize;
    let mut path_bytes = 0usize;
    let mut max_depth = 0usize;
    let mut prev_dir: &[u8] = b"";

    for path in paths {
        let dir_prefix = match path.iter().rposition(|&b| b == b'/') {
            Some(pos) => path.get(..pos).unwrap_or_default(),
            None => b"",
        };
        if dir_prefix != prev_dir && !dir_prefix.is_empty() {
            let mut prev_parts = if prev_dir.is_empty() {
                None
            } else {
                Some(prev_dir.split(|&b| b == b'/'))
            };
            let mut diverged = false;
            let mut depth = 0usize;
            let mut prefix_len = 0usize;
            for comp in dir_prefix.split(|&b| b == b'/') {
                depth = depth.saturating_add(1);
                if depth >= MAX_DEPTH {
                    return Err(exceeded("working-copy tree depth limit").into());
                }
                if prefix_len > 0 {
                    prefix_len = prefix_len.saturating_add(1);
                }
                prefix_len = prefix_len.saturating_add(comp.len());
                if !diverged {
                    let prev_comp = prev_parts.as_mut().and_then(Iterator::next);
                    if prev_comp == Some(comp) {
                        continue;
                    }
                    diverged = true;
                }
                entries = entries
                    .checked_add(1)
                    .filter(|&n| n <= MAX_ENTRIES)
                    .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
                path_bytes = path_bytes
                    .checked_add(prefix_len)
                    .filter(|&n| n <= MAX_PATH_BYTES)
                    .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
                if depth > max_depth {
                    max_depth = depth;
                }
            }
        }
        entries = entries
            .checked_add(1)
            .filter(|&n| n <= MAX_ENTRIES)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        path_bytes = path_bytes
            .checked_add(path.len())
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        prev_dir = dir_prefix;
    }

    Ok(TreeStats {
        entries,
        path_bytes,
        max_depth,
        max_depth_exact: true,
    })
}

/// Bounded local `ObjectId -> (TreeStats, ConflictState)` index persisted at
/// `.ord/tree-stats.cache`.
#[derive(Clone)]
pub struct TreeStatsIndex {
    entries: BoundedLruMap<TreeStatsRecord>,
}

impl std::fmt::Debug for TreeStatsIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeStatsIndex")
            .field("len", &self.entries.len())
            .field("max_entries", &self.entries.max_entries)
            .finish()
    }
}

impl Default for TreeStatsIndex {
    fn default() -> Self {
        Self::new(MAX_PERSISTED_TREE_STATS_ENTRIES)
    }
}

impl TreeStatsIndex {
    /// Creates an empty index bounded to `max_entries`.
    pub fn new(max_entries: usize) -> Self {
        Self::with_capacity(max_entries, 0)
    }

    fn with_capacity(max_entries: usize, initial_capacity: usize) -> Self {
        Self {
            entries: BoundedLruMap::with_capacity(max_entries, initial_capacity),
        }
    }

    /// Path to `.ord/tree-stats.cache` for `repo`.
    pub fn path(repo: &Repo) -> PathBuf {
        repo.dir().join(TREE_STATS_CACHE_FILE)
    }

    /// Number of entries currently stored in this index.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether this index contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.len() == 0
    }

    /// Looks up cached [`TreeStats`] for `id`.
    pub fn get(&mut self, id: &ObjectId) -> Option<TreeStats> {
        self.entries.get(id).map(|record| record.stats)
    }

    #[cfg(test)]
    pub(crate) fn get_conflict_state(&mut self, id: &ObjectId) -> Option<ConflictState> {
        self.entries.get(id).map(|record| record.conflict)
    }

    /// Inserts or refreshes `(id, stats)`, evicting the least-recently-used
    /// entry when the configured capacity is reached. Preserves an existing
    /// known conflict state if `stats` matches.
    pub fn insert(&mut self, id: ObjectId, stats: TreeStats) {
        self.insert_record(id, stats, ConflictState::Unknown);
    }

    #[cfg(test)]
    pub(crate) fn insert_with_conflict(
        &mut self,
        id: ObjectId,
        stats: TreeStats,
        conflict: ConflictState,
    ) {
        self.insert_record(id, stats, conflict);
    }

    fn insert_record(&mut self, id: ObjectId, stats: TreeStats, conflict: ConflictState) {
        let (merged_stats, merged_conflict) = match self.entries.entries.get(&id) {
            Some(&(existing, _))
                if existing.stats.entries == stats.entries
                    && existing.stats.path_bytes == stats.path_bytes =>
            {
                let merged_stats = existing.stats.merge_same_tree(stats);
                let merged_conflict = match conflict {
                    ConflictState::Unknown => existing.conflict,
                    other => other,
                };
                (merged_stats, merged_conflict)
            }
            _ => (stats, conflict),
        };
        self.entries.insert(
            id,
            TreeStatsRecord {
                stats: merged_stats,
                conflict: merged_conflict,
            },
        );
    }

    /// Loads `.ord/tree-stats.cache` for `repo`, degrading cleanly to an empty
    /// index if missing, unreadable, truncated, or corrupt.
    pub fn load(repo: &Repo) -> Self {
        Self::load_from(&Self::path(repo), MAX_PERSISTED_TREE_STATS_ENTRIES)
    }

    /// Loads an index from an explicit `path` (replaying any matching sibling
    /// `.journal` file), bounded to `max_entries`. Any I/O, checksum, or
    /// structural failure on the base file returns an empty index; invalid
    /// journal tails stop replay cleanly while keeping all prior valid entries.
    pub fn load_from(path: &Path, max_entries: usize) -> Self {
        let Ok(BoundedFile::Bytes(bytes)) = read_bounded(path, MAX_STATS_INDEX_BYTES) else {
            return Self::new(max_entries);
        };
        let Some((base_meta, count, payload)) = parse_base_bytes(&bytes) else {
            return Self::new(max_entries);
        };
        let mut index = Self::with_capacity(max_entries, count);
        if decode_records_payload(payload, |id, stats, conflict| {
            index.insert_record(id, stats, conflict);
        })
        .is_none()
        {
            return Self::new(max_entries);
        }
        let remaining_budget = MAX_STATS_INDEX_BYTES.saturating_sub(base_meta.len);
        if remaining_budget >= STATS_JOURNAL_HEADER_LEN as u64
            && let Ok(BoundedFile::Bytes(jbytes)) =
                read_bounded(&journal_path_for(path), remaining_budget)
        {
            replay_journal_into(&jbytes, base_meta, |id, stats, conflict| {
                index.insert_record(id, stats, conflict);
            });
        }
        index
    }

    /// Best-effort atomic write of `.ord/tree-stats.cache` for `repo`.
    pub fn save(&self, repo: &Repo) {
        self.save_to(repo.dir());
    }

    /// Best-effort atomic write of `tree-stats.cache` into `dir`, removing any
    /// superseded `tree-stats.cache.journal`.
    pub fn save_to(&self, dir: &Path) {
        let Some(encoded) = self.encode() else {
            return;
        };
        if u64::try_from(encoded.len()).is_ok_and(|len| len > MAX_STATS_INDEX_BYTES) {
            return;
        }
        let Ok((temp_path, mut file)) =
            create_prefixed_temp_file(dir, TREE_STATS_CACHE_TEMP_PREFIX)
        else {
            return;
        };
        let written = file.write_all(&encoded);
        drop(file);
        let target = dir.join(TREE_STATS_CACHE_FILE);
        if written.is_err() || rename_with_retry(&temp_path, &target).is_err() {
            let _ = fs::remove_file(&temp_path);
            return;
        }
        let _ = fs::remove_file(dir.join(TREE_STATS_CACHE_JOURNAL_FILE));
    }

    /// Merges `entries` (ordered oldest-to-newest) into `.ord/tree-stats.cache`
    /// and writes it atomically. No-op when `entries` is empty.
    pub fn persist_entries(repo: &Repo, entries: &[(ObjectId, TreeStats)]) {
        Self::persist_entries_to(repo.dir(), entries);
    }

    /// Merges `records` (ordered oldest-to-newest, preserving conflict state)
    /// into `.ord/tree-stats.cache` and writes it atomically. No-op when
    /// `records` is empty.
    pub fn persist_records(repo: &Repo, records: &[(ObjectId, TreeStatsRecord)]) {
        Self::persist_records_to(repo.dir(), records);
    }

    fn persist_entries_to(dir: &Path, entries: &[(ObjectId, TreeStats)]) {
        if entries.is_empty() {
            return;
        }
        let records: Vec<(ObjectId, TreeStatsRecord)> = entries
            .iter()
            .map(|(id, stats)| {
                (
                    id.clone(),
                    TreeStatsRecord {
                        stats: *stats,
                        conflict: ConflictState::Unknown,
                    },
                )
            })
            .collect();
        Self::persist_records_to(dir, &records);
    }

    pub(crate) fn persist_records_to(dir: &Path, records: &[(ObjectId, TreeStatsRecord)]) {
        if records.is_empty() {
            return;
        }
        if try_append_journal(dir, records) {
            return;
        }
        let path = dir.join(TREE_STATS_CACHE_FILE);
        let mut index = Self::load_from(&path, MAX_PERSISTED_TREE_STATS_ENTRIES);
        for (id, record) in records {
            index.insert_record(id.clone(), record.stats, record.conflict);
        }
        index.save_to(dir);
    }

    fn ordered_entries(&self) -> Vec<(u64, &ObjectId, TreeStatsRecord)> {
        let mut items: Vec<(u64, &ObjectId, TreeStatsRecord)> = self
            .entries
            .entries
            .iter()
            .map(|(id, &(record, tick))| (tick, id, record))
            .collect();
        items.sort_unstable_by_key(|&(tick, _, _)| tick);
        items
    }

    fn encode(&self) -> Option<Vec<u8>> {
        let ordered = self.ordered_entries();
        let cap = self
            .entries
            .max_entries
            .min(MAX_PERSISTED_TREE_STATS_ENTRIES);
        let skip = ordered.len().saturating_sub(cap);
        let kept = ordered.get(skip..)?;
        let count = u32::try_from(kept.len()).ok()?;
        let mut out = Vec::with_capacity(kept.len().saturating_mul(87).saturating_add(16));
        out.extend_from_slice(STATS_INDEX_MAGIC);
        out.extend_from_slice(&count.to_le_bytes());
        for &(_, id, record) in kept {
            encode_record(&mut out, id, record)?;
        }
        let crc = pqvcs_kernel::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Some(out)
    }
}

impl<'a> TreeCache<'a> {
    /// Seeds verified [`TreeStats`] for `id` into the in-memory stats cache
    /// without marking the cache dirty for disk persistence.
    pub fn seed_stats(&mut self, id: ObjectId, stats: TreeStats) {
        self.stats.insert(id, Some(stats));
    }

    /// Seeds verified [`TreeStats`] and [`SubtreeConflictSummary::Clean`] for
    /// `id` into memory without marking the cache dirty for disk persistence.
    pub fn seed_clean_subtree(&mut self, id: ObjectId, stats: TreeStats) {
        self.stats.insert(id.clone(), Some(stats));
        self.conflict_summaries
            .insert(id, SubtreeConflictSummary::Clean(Some(stats)));
    }

    /// Returns the cached [`SubtreeConflictState`] of a directory target.
    /// Non-tree opaque directory targets (`has_stats == false`) contain no
    /// conflict entries and are treated as [`SubtreeConflictState::Clean`].
    pub(in crate::wc) fn conflict_state_of_dir(
        &mut self,
        id: &ObjectId,
        has_stats: bool,
    ) -> SubtreeConflictState {
        if !has_stats {
            return SubtreeConflictState::Clean;
        }
        match self.conflict_summary(id) {
            Some(SubtreeConflictSummary::Clean(_)) => SubtreeConflictState::Clean,
            Some(SubtreeConflictSummary::Conflicted) => SubtreeConflictState::Conflicted,
            None => SubtreeConflictState::Unknown,
        }
    }

    /// Records computed [`TreeStats`] together with a [`SubtreeConflictState`].
    pub(in crate::wc) fn record_stats_and_conflict(
        &mut self,
        id: ObjectId,
        stats: Option<TreeStats>,
        conflict: SubtreeConflictState,
    ) {
        match conflict {
            SubtreeConflictState::Clean => {
                self.record_conflict_summary(id, SubtreeConflictSummary::Clean(stats));
            }
            SubtreeConflictState::Conflicted => {
                if let Some(s) = stats {
                    self.record_computed_stats(id.clone(), Some(s));
                }
                self.record_conflicted_subtree(id);
            }
            SubtreeConflictState::Unknown => {
                if let Some(s) = stats {
                    self.record_computed_stats(id, Some(s));
                }
            }
        }
    }

    pub(super) fn record_conflict_summary(
        &mut self,
        id: ObjectId,
        summary: SubtreeConflictSummary,
    ) {
        match summary {
            SubtreeConflictSummary::Clean(Some(stats)) => {
                let existing_stats = self.stats.entries.get(&id).and_then(|&(v, _)| v);
                let merged_stats = existing_stats.map_or(stats, |prev| prev.merge_same_tree(stats));
                let already_clean = matches!(
                    self.conflict_summaries.entries.get(&id),
                    Some(&(SubtreeConflictSummary::Clean(Some(prev)), _)) if prev == merged_stats
                );
                if !already_clean || existing_stats != Some(merged_stats) {
                    self.dirty_stats_keys.insert(id.clone());
                }
                self.stats.insert(id.clone(), Some(merged_stats));
                self.conflict_summaries
                    .insert(id, SubtreeConflictSummary::Clean(Some(merged_stats)));
                return;
            }
            SubtreeConflictSummary::Clean(None) => {
                if let Some(s) = self.stats.entries.get(&id).and_then(|&(v, _)| v) {
                    return self
                        .record_conflict_summary(id, SubtreeConflictSummary::Clean(Some(s)));
                }
                if matches!(
                    self.conflict_summaries.entries.get(&id),
                    Some(&(SubtreeConflictSummary::Clean(Some(_)), _))
                ) {
                    return;
                }
            }
            SubtreeConflictSummary::Conflicted => {
                let already_conflicted = matches!(
                    self.conflict_summaries.entries.get(&id),
                    Some(&(SubtreeConflictSummary::Conflicted, _))
                );
                if !already_conflicted
                    && self.stats.entries.get(&id).and_then(|&(v, _)| v).is_some()
                {
                    self.dirty_stats_keys.insert(id.clone());
                }
            }
        }
        self.conflict_summaries.insert(id, summary);
    }

    /// Records a newly verified conflict-free subtree and its [`TreeStats`] in
    /// the conflict summary cache, marking local stats dirty for persistence.
    pub fn record_clean_subtree(&mut self, id: ObjectId, stats: TreeStats) {
        self.insert_conflict_summary(id, SubtreeConflictSummary::Clean(Some(stats)));
    }

    /// Records that the subtree rooted at `id` contains at least one conflict.
    pub fn record_conflicted_subtree(&mut self, id: ObjectId) {
        self.insert_conflict_summary(id, SubtreeConflictSummary::Conflicted);
    }

    /// Returns cached [`TreeStats`] if `id` is already known to be conflict-free.
    pub fn cached_clean_subtree_stats(&mut self, id: &ObjectId) -> Option<TreeStats> {
        match self.conflict_summary(id) {
            Some(SubtreeConflictSummary::Clean(stats)) => stats,
            _ => None,
        }
    }

    /// Returns `true` if `id` is already known to contain a conflict.
    pub fn is_conflicted_subtree(&mut self, id: &ObjectId) -> bool {
        matches!(
            self.conflict_summary(id),
            Some(SubtreeConflictSummary::Conflicted)
        )
    }

    /// Returns cached verified [`TreeStats`] for `id`, if present.
    pub fn cached_root_stats(&mut self, id: &ObjectId) -> Option<TreeStats> {
        self.stats.get(id).copied().flatten()
    }

    /// Records newly computed [`TreeStats`] in memory and marks the key
    /// dirty when a new verified entry is added or changed.
    pub(super) fn record_computed_stats(&mut self, id: ObjectId, stats: Option<TreeStats>) {
        let merged = match (self.stats.entries.get(&id).and_then(|&(v, _)| v), stats) {
            (Some(existing), Some(new_stats)) => Some(existing.merge_same_tree(new_stats)),
            (_, other) => other,
        };
        if let Some(new_stats) = merged {
            if self.stats.entries.get(&id).and_then(|&(v, _)| v) != Some(new_stats) {
                self.dirty_stats_keys.insert(id.clone());
            }
            if matches!(
                self.conflict_summaries.entries.get(&id),
                Some(&(SubtreeConflictSummary::Clean(None), _))
            ) {
                self.conflict_summaries
                    .insert(id.clone(), SubtreeConflictSummary::Clean(Some(new_stats)));
            }
        }
        self.stats.insert(id, merged);
    }

    pub(in crate::wc) fn insert_stats(&mut self, id: ObjectId, stats: Option<TreeStats>) {
        self.record_computed_stats(id, stats);
    }

    pub(in crate::wc) fn conflict_summary(
        &mut self,
        id: &ObjectId,
    ) -> Option<SubtreeConflictSummary> {
        self.conflict_summaries.get(id).copied()
    }

    pub(in crate::wc) fn insert_conflict_summary(
        &mut self,
        id: ObjectId,
        summary: SubtreeConflictSummary,
    ) {
        self.record_conflict_summary(id, summary);
    }

    /// Creates a [`TreeCache`] backed by `store` and pre-seeded from
    /// `.ord/tree-stats.cache` for `repo`.
    pub fn with_local_stats(store: &'a dyn pqvcs_kernel::store::ObjectStore, repo: &Repo) -> Self {
        let mut cache = Self::new(store);
        cache.load_local_stats(repo);
        cache
    }

    /// Seeds this cache from `.ord/tree-stats.cache` (and any matching
    /// `.ord/tree-stats.cache.journal`) for `repo`, streaming entries directly
    /// in disk order into pre-sized maps without intermediate sorting.
    pub fn load_local_stats(&mut self, repo: &Repo) {
        self.load_local_stats_from(&TreeStatsIndex::path(repo));
    }

    pub(crate) fn load_local_stats_from(&mut self, path: &Path) {
        let Ok(BoundedFile::Bytes(bytes)) = read_bounded(path, MAX_STATS_INDEX_BYTES) else {
            return;
        };
        let Some((base_meta, count, payload)) = parse_base_bytes(&bytes) else {
            return;
        };
        self.stats.reserve(count);
        let mut reserved_conflicts = false;
        let mut seen = 0usize;
        let _ = decode_records_payload(payload, |id, stats, conflict| {
            if !matches!(conflict, ConflictState::Unknown) && !reserved_conflicts {
                self.conflict_summaries.reserve(count.saturating_sub(seen));
                reserved_conflicts = true;
            }
            seen = seen.saturating_add(1);
            self.seed_streamed_record(id, stats, conflict);
        });
        let remaining_budget = MAX_STATS_INDEX_BYTES.saturating_sub(base_meta.len);
        if remaining_budget >= STATS_JOURNAL_HEADER_LEN as u64
            && let Ok(BoundedFile::Bytes(jbytes)) =
                read_bounded(&journal_path_for(path), remaining_budget)
        {
            replay_journal_into(&jbytes, base_meta, |id, stats, conflict| {
                self.seed_streamed_record(id, stats, conflict);
            });
        }
    }

    fn seed_streamed_record(&mut self, id: ObjectId, stats: TreeStats, conflict: ConflictState) {
        let existing_stats = self.stats.entries.get(&id).and_then(|&(v, _)| v);
        let (merged_stats, merged_conflict) = match existing_stats {
            Some(prev) if prev.entries == stats.entries && prev.path_bytes == stats.path_bytes => {
                let merged_stats = prev.merge_same_tree(stats);
                let existing_conflict = match self.conflict_summaries.entries.get(&id) {
                    Some(&(SubtreeConflictSummary::Clean(_), _)) => ConflictState::Clean,
                    Some(&(SubtreeConflictSummary::Conflicted, _)) => ConflictState::Conflicted,
                    None => ConflictState::Unknown,
                };
                let merged_conflict = match conflict {
                    ConflictState::Unknown => existing_conflict,
                    other => other,
                };
                (merged_stats, merged_conflict)
            }
            _ => (stats, conflict),
        };
        self.stats.insert(id.clone(), Some(merged_stats));
        match merged_conflict {
            ConflictState::Clean => {
                self.conflict_summaries
                    .insert(id, SubtreeConflictSummary::Clean(Some(merged_stats)));
            }
            ConflictState::Conflicted => {
                self.conflict_summaries
                    .insert(id, SubtreeConflictSummary::Conflicted);
            }
            ConflictState::Unknown => {
                self.conflict_summaries.entries.remove(&id);
            }
        }
    }

    /// Seeds this cache from an in-memory [`TreeStatsIndex`] (preserving LRU
    /// recency order without marking the cache dirty).
    pub fn seed_stats_from_index(&mut self, index: &TreeStatsIndex) {
        let ordered = index.ordered_entries();
        self.stats.reserve(ordered.len());
        let mut reserved_conflicts = false;
        for (seen, &(_, id, record)) in ordered.iter().enumerate() {
            if !matches!(record.conflict, ConflictState::Unknown) && !reserved_conflicts {
                self.conflict_summaries
                    .reserve(ordered.len().saturating_sub(seen));
                reserved_conflicts = true;
            }
            self.stats.insert(id.clone(), Some(record.stats));
            match record.conflict {
                ConflictState::Clean => {
                    self.conflict_summaries.insert(
                        id.clone(),
                        SubtreeConflictSummary::Clean(Some(record.stats)),
                    );
                }
                ConflictState::Conflicted => {
                    self.conflict_summaries
                        .insert(id.clone(), SubtreeConflictSummary::Conflicted);
                }
                ConflictState::Unknown => {}
            }
        }
    }

    /// Extracts newly computed verified [`TreeStatsRecord`] entries (preserving
    /// subtree conflict state) in LRU recency order for dirty keys only, or an
    /// empty `Vec` when no keys were modified.
    pub fn take_dirty_records(&self) -> Vec<(ObjectId, TreeStatsRecord)> {
        if self.dirty_stats_keys.is_empty() {
            return Vec::new();
        }
        let mut items: Vec<(u64, ObjectId, TreeStatsRecord)> = self
            .dirty_stats_keys
            .iter()
            .filter_map(|id| {
                if let Some(&(Some(stats), tick)) = self.stats.entries.get(id) {
                    let conflict = match self.conflict_summaries.entries.get(id) {
                        Some(&(SubtreeConflictSummary::Clean(_), _)) => ConflictState::Clean,
                        Some(&(SubtreeConflictSummary::Conflicted, _)) => ConflictState::Conflicted,
                        None => ConflictState::Unknown,
                    };
                    Some((tick, id.clone(), TreeStatsRecord { stats, conflict }))
                } else if let Some(&(SubtreeConflictSummary::Clean(Some(stats)), tick)) =
                    self.conflict_summaries.entries.get(id)
                {
                    Some((
                        tick,
                        id.clone(),
                        TreeStatsRecord {
                            stats,
                            conflict: ConflictState::Clean,
                        },
                    ))
                } else {
                    None
                }
            })
            .collect();
        items.sort_unstable_by_key(|&(tick, _, _)| tick);
        items
            .into_iter()
            .map(|(_, id, record)| (id, record))
            .collect()
    }

    /// Extracts newly computed verified [`TreeStats`] entries in LRU recency
    /// order for dirty keys only, or an empty `Vec` otherwise.
    pub fn take_dirty_stats(&self) -> Vec<(ObjectId, TreeStats)> {
        if self.dirty_stats_keys.is_empty() {
            return Vec::new();
        }
        let mut items: Vec<(u64, ObjectId, TreeStats)> = self
            .dirty_stats_keys
            .iter()
            .filter_map(|id| {
                self.stats
                    .entries
                    .get(id)
                    .and_then(|&(opt_stats, tick)| opt_stats.map(|s| (tick, id.clone(), s)))
            })
            .collect();
        items.sort_unstable_by_key(|&(tick, _, _)| tick);
        items
            .into_iter()
            .map(|(_, id, stats)| (id, stats))
            .collect()
    }

    /// Persists any newly computed verified [`TreeStats`] entries to
    /// `.ord/tree-stats.cache` via an atomic write-and-rename.
    pub fn persist_local_stats(&self, repo: &Repo) {
        if self.dirty_stats_keys.is_empty() {
            return;
        }
        self.persist_local_stats_to(repo.dir());
    }

    /// Persists newly computed verified [`TreeStats`] entries and conflict
    /// states into `dir/tree-stats.cache`, merging with any existing valid
    /// index on disk.
    pub fn persist_local_stats_to(&self, dir: &Path) {
        let records = self.take_dirty_records();
        TreeStatsIndex::persist_records_to(dir, &records);
    }
}
