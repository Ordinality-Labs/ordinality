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
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::repo::Repo;
use crate::temp_name::{create_prefixed_temp_file, TREE_STATS_CACHE_TEMP_PREFIX};
use crate::wc::tree_snapshot::BoundedLruMap;

use super::{TreeCache, TreeStats, MAX_DEPTH, MAX_ENTRIES, MAX_PATH_BYTES};

/// File name of the local `TreeStats` index inside `.ord/`.
pub const TREE_STATS_CACHE_FILE: &str = "tree-stats.cache";

/// Maximum number of `(ObjectId, TreeStats)` entries persisted on disk.
pub const MAX_PERSISTED_TREE_STATS_ENTRIES: usize = 65_536;

/// Magic header and schema version for `.ord/tree-stats.cache`.
const STATS_INDEX_MAGIC: &[u8; 8] = b"ORDTST\x00\x01";

/// Upper bound on `.ord/tree-stats.cache` size read into memory (16 MiB).
const MAX_STATS_INDEX_BYTES: u64 = 16 * 1024 * 1024;

impl TreeStats {
    /// Constructs a [`TreeStats`] from raw counts after verifying that they
    /// satisfy [`MAX_ENTRIES`], [`MAX_PATH_BYTES`], and [`MAX_DEPTH`].
    pub fn from_verified_parts(
        entries: usize,
        path_bytes: usize,
        max_depth: usize,
    ) -> Option<Self> {
        if entries > MAX_ENTRIES || path_bytes > MAX_PATH_BYTES || max_depth >= MAX_DEPTH {
            return None;
        }
        Some(Self {
            entries,
            path_bytes,
            max_depth,
        })
    }

    /// Total expanded entry count (intermediate directories plus leaves).
    pub const fn entries(self) -> usize {
        self.entries
    }

    /// Total expanded path bytes across all entries.
    pub const fn path_bytes(self) -> usize {
        self.path_bytes
    }

    /// Maximum directory depth below this node.
    pub const fn max_depth(self) -> usize {
        self.max_depth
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
    })
}

/// Bounded local `ObjectId -> TreeStats` index persisted at
/// `.ord/tree-stats.cache`.
#[derive(Clone)]
pub struct TreeStatsIndex {
    entries: BoundedLruMap<TreeStats>,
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
        Self {
            entries: BoundedLruMap::new(max_entries),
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
        self.entries.get(id).copied()
    }

    /// Inserts or refreshes `(id, stats)`, evicting the least-recently-used
    /// entry when the configured capacity is reached.
    pub fn insert(&mut self, id: ObjectId, stats: TreeStats) {
        self.entries.insert(id, stats);
    }

    /// Loads `.ord/tree-stats.cache` for `repo`, degrading cleanly to an empty
    /// index if missing, unreadable, truncated, or corrupt.
    pub fn load(repo: &Repo) -> Self {
        Self::load_from(&Self::path(repo), MAX_PERSISTED_TREE_STATS_ENTRIES)
    }

    /// Loads an index from an explicit `path`, bounded to `max_entries`.
    /// Any I/O, checksum, or structural failure returns an empty index.
    pub fn load_from(path: &Path, max_entries: usize) -> Self {
        let Ok(BoundedFile::Bytes(bytes)) = read_bounded(path, MAX_STATS_INDEX_BYTES) else {
            return Self::new(max_entries);
        };
        Self::decode(&bytes, max_entries).unwrap_or_else(|| Self::new(max_entries))
    }

    /// Best-effort atomic write of `.ord/tree-stats.cache` for `repo`.
    pub fn save(&self, repo: &Repo) {
        self.save_to(repo.dir());
    }

    /// Best-effort atomic write of `tree-stats.cache` into `dir`.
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
        }
    }

    /// Merges `entries` (ordered oldest-to-newest) into `.ord/tree-stats.cache`
    /// and writes it atomically. No-op when `entries` is empty.
    pub fn persist_entries(repo: &Repo, entries: &[(ObjectId, TreeStats)]) {
        Self::persist_entries_to(repo.dir(), entries);
    }

    fn persist_entries_to(dir: &Path, entries: &[(ObjectId, TreeStats)]) {
        if entries.is_empty() {
            return;
        }
        let path = dir.join(TREE_STATS_CACHE_FILE);
        let mut index = Self::load_from(&path, MAX_PERSISTED_TREE_STATS_ENTRIES);
        for (id, stats) in entries {
            index.insert(id.clone(), *stats);
        }
        index.save_to(dir);
    }

    fn ordered_entries(&self) -> Vec<(u64, &ObjectId, TreeStats)> {
        let mut items: Vec<(u64, &ObjectId, TreeStats)> = self
            .entries
            .entries
            .iter()
            .map(|(id, &(stats, tick))| (tick, id, stats))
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
        let mut out = Vec::with_capacity(kept.len().saturating_mul(80).saturating_add(16));
        out.extend_from_slice(STATS_INDEX_MAGIC);
        out.extend_from_slice(&count.to_le_bytes());
        for &(_, id, stats) in kept {
            out.push(alg_to_tag(id.alg()));
            out.extend_from_slice(id.digest());
            out.extend_from_slice(&(u64::try_from(stats.entries).ok()?).to_le_bytes());
            out.extend_from_slice(&(u64::try_from(stats.path_bytes).ok()?).to_le_bytes());
            out.extend_from_slice(&(u32::try_from(stats.max_depth).ok()?).to_le_bytes());
        }
        let crc = pqvcs_kernel::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Some(out)
    }

    fn decode(bytes: &[u8], max_entries: usize) -> Option<Self> {
        let body_len = bytes.len().checked_sub(4)?;
        let (body, crc_bytes) = bytes.split_at_checked(body_len)?;
        let expected_crc = u32::from_le_bytes(crc_bytes.try_into().ok()?);
        if pqvcs_kernel::crc32c(body) != expected_crc {
            return None;
        }
        let (magic, mut rest) = body.split_at_checked(STATS_INDEX_MAGIC.len())?;
        if magic != STATS_INDEX_MAGIC {
            return None;
        }
        let (count_bytes, after_count) = rest.split_at_checked(4)?;
        let count = usize::try_from(u32::from_le_bytes(count_bytes.try_into().ok()?)).ok()?;
        if count > MAX_PERSISTED_TREE_STATS_ENTRIES {
            return None;
        }
        rest = after_count;
        let mut index = Self::new(max_entries);
        for _ in 0..count {
            let (&alg_tag, after_tag) = rest.split_first()?;
            let alg = tag_to_alg(alg_tag)?;
            let (digest, after_digest) = after_tag.split_at_checked(alg_digest_len(alg))?;
            let id = ObjectId::from_digest(alg, digest).ok()?;
            let (entries_b, after_entries) = after_digest.split_at_checked(8)?;
            let (path_bytes_b, after_pb) = after_entries.split_at_checked(8)?;
            let (depth_b, next_rest) = after_pb.split_at_checked(4)?;
            let entries = usize::try_from(u64::from_le_bytes(entries_b.try_into().ok()?)).ok()?;
            let path_bytes =
                usize::try_from(u64::from_le_bytes(path_bytes_b.try_into().ok()?)).ok()?;
            let max_depth = usize::try_from(u32::from_le_bytes(depth_b.try_into().ok()?)).ok()?;
            let stats = TreeStats::from_verified_parts(entries, path_bytes, max_depth)?;
            index.insert(id, stats);
            rest = next_rest;
        }
        if !rest.is_empty() {
            return None;
        }
        Some(index)
    }
}

fn alg_digest_len(alg: HashAlgorithm) -> usize {
    match alg {
        HashAlgorithm::Sha384 => 48,
        HashAlgorithm::Sha512 => 64,
    }
}

fn alg_to_tag(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    }
}

fn tag_to_alg(tag: u8) -> Option<HashAlgorithm> {
    match tag {
        0 => Some(HashAlgorithm::Sha384),
        1 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

impl TreeCache<'_> {
    /// Seeds verified [`TreeStats`] for `id` into the in-memory stats cache
    /// without marking the cache dirty for disk persistence.
    pub fn seed_stats(&mut self, id: ObjectId, stats: TreeStats) {
        self.stats.insert(id, Some(stats));
    }

    /// Returns cached verified [`TreeStats`] for `id`, if present.
    pub fn cached_root_stats(&mut self, id: &ObjectId) -> Option<TreeStats> {
        self.stats.get(id).copied().flatten()
    }

    /// Records newly computed [`TreeStats`] in memory and marks the cache
    /// dirty when a new verified entry is added.
    pub(super) fn record_computed_stats(&mut self, id: ObjectId, stats: Option<TreeStats>) {
        if let Some(new_stats) = stats
            && self.stats.entries.get(&id).and_then(|&(v, _)| v) != Some(new_stats)
        {
            self.stats_dirty = true;
        }
        self.stats.insert(id, stats);
    }

    /// Seeds this cache from `.ord/tree-stats.cache` for `repo`.
    pub fn load_local_stats(&mut self, repo: &Repo) {
        self.seed_stats_from_index(&TreeStatsIndex::load(repo));
    }

    /// Seeds this cache from an in-memory [`TreeStatsIndex`] (preserving LRU
    /// recency order without marking the cache dirty).
    pub fn seed_stats_from_index(&mut self, index: &TreeStatsIndex) {
        for &(_, id, stats) in &index.ordered_entries() {
            self.stats.insert(id.clone(), Some(stats));
        }
    }

    /// Extracts newly computed verified [`TreeStats`] entries in LRU recency
    /// order if this cache computed any new stats, or an empty `Vec` otherwise.
    pub fn take_dirty_stats(&self) -> Vec<(ObjectId, TreeStats)> {
        if !self.stats_dirty {
            return Vec::new();
        }
        let mut items: Vec<(u64, ObjectId, TreeStats)> = self
            .stats
            .entries
            .iter()
            .filter_map(|(id, &(opt_stats, tick))| opt_stats.map(|s| (tick, id.clone(), s)))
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
        if !self.stats_dirty {
            return;
        }
        self.persist_local_stats_to(repo.dir());
    }

    /// Persists newly computed verified [`TreeStats`] entries into
    /// `dir/tree-stats.cache`, merging with any existing valid index on disk.
    pub fn persist_local_stats_to(&self, dir: &Path) {
        let entries = self.take_dirty_stats();
        TreeStatsIndex::persist_entries_to(dir, &entries);
    }
}
