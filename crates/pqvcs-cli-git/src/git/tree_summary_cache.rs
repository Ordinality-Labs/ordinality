//! Persistent derived local cache (`.ord/git/tree-summary-cache`) storing
//! content-addressed Git tree [`TreeStats`] and Ordinality [`TreeAttrSummary`]
//! records across import, standalone export, and staged-tree rehydration.
//!
//! This file is a purely derived optimization cache with no format stability
//! guarantee: missing, truncated, oversized, version-mismatched, or
//! limit-mismatched files fail closed and fall back to full tree traversal.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::{TreeAttrSummary, TreeBudget, TreeStats};
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::attributes::AttributesLoader;
use super::import::tree_budget::TreeBudgetCache;

/// Magic header and internal format version for `.ord/git/tree-summary-cache`.
const CACHE_MAGIC: &[u8; 8] = b"ORDTSUM\x01";
/// Trailing end marker proving the file was not zero-filled or tail-truncated.
const CACHE_END_MARKER: &[u8; 8] = b"ORDTEND\x01";
/// Fixed header size: 8-byte magic/version + three 8-byte `TreeBudget` limits.
const HEADER_LEN: usize = CACHE_MAGIC.len() + 24;
/// Fixed framing overhead: header + two u32 section counts + trailing end marker.
const FRAMING_OVERHEAD: usize = HEADER_LEN + 8 + CACHE_END_MARKER.len();

/// Maximum on-disk size for `.ord/git/tree-summary-cache`.
pub(crate) const MAX_TREE_SUMMARY_CACHE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum number of Git tree `TreeStats` entries retained on disk.
const MAX_GIT_TREE_ENTRIES: usize = 32_768;
/// Maximum number of Ordinality `TreeAttrSummary` entries retained on disk.
const MAX_ORD_TREE_ENTRIES: usize = 32_768;

/// Bounded, insertion-ordered cache table with O(1) lookup and deterministic
/// FIFO eviction.
#[derive(Debug)]
struct BoundedTable<K, V> {
    order: VecDeque<K>,
    map: HashMap<K, V>,
}

impl<K, V> Default for BoundedTable<K, V> {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            map: HashMap::new(),
        }
    }
}

impl<K, V> BoundedTable<K, V>
where
    K: Eq + std::hash::Hash + Clone,
    V: PartialEq,
{
    fn insert(&mut self, key: K, value: V, max_entries: usize) -> bool {
        if let Some(existing) = self.map.get(&key) {
            if *existing == value {
                return false;
            }
            self.map.insert(key, value);
            return true;
        }
        if max_entries == 0 {
            return false;
        }
        while self.order.len() >= max_entries {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
        true
    }

    fn iter_ordered(&self) -> impl Iterator<Item = (&K, &V)> {
        self.order
            .iter()
            .filter_map(|key| self.map.get(key).map(|value| (key, value)))
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Persisted derived cache of Git [`TreeStats`] and Ordinality
/// [`TreeAttrSummary`] entries stored at `.ord/git/tree-summary-cache`.
#[derive(Debug, Default)]
pub(crate) struct TreeSummaryCache {
    git_trees: BoundedTable<(GitId, bool), TreeStats>,
    ord_trees: BoundedTable<ObjectId, TreeAttrSummary>,
    dirty: bool,
}

impl TreeSummaryCache {
    pub(crate) fn path(repo: &Repo) -> PathBuf {
        repo.dir().join("git").join("tree-summary-cache")
    }

    /// Loads `.ord/git/tree-summary-cache`, returning an empty cache if absent,
    /// oversized, corrupt, truncated, or mismatched in format version or
    /// [`TreeBudget`] limits.
    pub(crate) fn load(repo: &Repo) -> Self {
        let path = Self::path(repo);
        let Ok(BoundedFile::Bytes(bytes)) = read_bounded(&path, MAX_TREE_SUMMARY_CACHE_BYTES)
        else {
            return Self::default();
        };
        decode_cache(&bytes, MAX_GIT_TREE_ENTRIES, MAX_ORD_TREE_ENTRIES).unwrap_or_default()
    }

    /// Seeds `budget_cache` with all persisted Git tree [`TreeStats`] entries.
    pub(crate) fn seed_git_budget_cache(&self, budget_cache: &mut TreeBudgetCache) {
        budget_cache.reserve(self.git_trees.len());
        for (key, &stats) in self.git_trees.iter_ordered() {
            budget_cache.entry(key.clone()).or_insert(stats);
        }
    }

    /// Seeds `attrs_loader` with all persisted Ordinality [`TreeAttrSummary`]
    /// entries.
    pub(crate) fn seed_attrs_loader(&self, attrs_loader: &mut AttributesLoader) {
        for (tree_id, summary) in self.ord_trees.iter_ordered() {
            attrs_loader.seed_ord_tree_summary(
                tree_id.clone(),
                summary.stats,
                summary.attr_files.clone(),
            );
        }
    }

    /// Merges newly computed entries from `budget_cache` in deterministic key
    /// order.
    pub(crate) fn merge_git_budget_cache(&mut self, budget_cache: &TreeBudgetCache) {
        let mut new_entries: Vec<(&(GitId, bool), TreeStats)> = budget_cache
            .iter()
            .filter(|(key, stats)| self.git_trees.map.get(*key) != Some(*stats))
            .map(|(key, &stats)| (key, stats))
            .collect();
        if new_entries.is_empty() {
            return;
        }
        new_entries.sort_by(|(a, _), (b, _)| a.0.bytes().cmp(b.0.bytes()).then(a.1.cmp(&b.1)));
        for (key, stats) in new_entries {
            if self
                .git_trees
                .insert(key.clone(), stats, MAX_GIT_TREE_ENTRIES)
            {
                self.dirty = true;
            }
        }
    }

    /// Merges newly computed Ordinality subtree summaries from `attrs_loader`
    /// in deterministic key order.
    pub(crate) fn merge_attrs_loader(&mut self, attrs_loader: &AttributesLoader) {
        let mut new_entries: Vec<(&ObjectId, TreeAttrSummary)> = attrs_loader
            .ord_tree_summaries()
            .filter_map(|(id, stats, attr_files)| {
                if let Some(existing) = self.ord_trees.map.get(id)
                    && existing.stats == stats
                    && existing.attr_files.as_slice() == attr_files
                {
                    return None;
                }
                Some((
                    id,
                    TreeAttrSummary {
                        stats,
                        attr_files: attr_files.to_vec(),
                    },
                ))
            })
            .collect();
        if new_entries.is_empty() {
            return;
        }
        new_entries.sort_by(|(a, _), (b, _)| a.digest().cmp(b.digest()));
        for (tree_id, summary) in new_entries {
            if self
                .ord_trees
                .insert(tree_id.clone(), summary, MAX_ORD_TREE_ENTRIES)
            {
                self.dirty = true;
            }
        }
    }

    /// Persists changes to `.ord/git/tree-summary-cache` atomically if
    /// modified, using unsynced atomic rename and ignoring write errors so
    /// read-only or ephemeral workspaces never abort sync.
    pub(crate) fn save_best_effort(&mut self, repo: &Repo) {
        if !self.dirty {
            return;
        }
        let encoded = encode_cache(
            &self.git_trees,
            &self.ord_trees,
            MAX_TREE_SUMMARY_CACHE_BYTES as usize,
        );
        let path = Self::path(repo);
        // Derived optimization cache: unsynced atomic rename avoids fsync
        // barriers, and the trailing end marker ensures a zero-filled or
        // tail-truncated file after power loss fails closed on load.
        if atomic_write_with_retry(&path, &encoded, WriteDurability::NONE).is_ok() {
            self.dirty = false;
        }
    }
}

fn git_entry_encoded_len(git_id: &GitId) -> usize {
    // 1 byte format tag + digest bytes + 1 byte skip_invalid_names + 24 bytes TreeStats
    git_id.bytes().len().saturating_add(26)
}

fn ord_entry_encoded_len(tree_id: &ObjectId, summary: &TreeAttrSummary) -> usize {
    // 1 byte alg tag + digest bytes + 24 bytes TreeStats + 4 bytes attr_files count
    let mut len = tree_id.digest().len().saturating_add(29);
    for (dir, blob_id) in &summary.attr_files {
        // 4 bytes dir_len + dir bytes + 1 byte alg tag + blob digest bytes
        len = len
            .saturating_add(5)
            .saturating_add(dir.len())
            .saturating_add(blob_id.digest().len());
    }
    len
}

fn encode_cache(
    git_trees: &BoundedTable<(GitId, bool), TreeStats>,
    ord_trees: &BoundedTable<ObjectId, TreeAttrSummary>,
    max_bytes: usize,
) -> Vec<u8> {
    let git_items: Vec<(&(GitId, bool), &TreeStats, usize)> = git_trees
        .iter_ordered()
        .map(|(k, v)| (k, v, git_entry_encoded_len(&k.0)))
        .collect();
    let ord_items: Vec<(&ObjectId, &TreeAttrSummary, usize)> = ord_trees
        .iter_ordered()
        .map(|(k, v)| (k, v, ord_entry_encoded_len(k, v)))
        .collect();

    let payload_budget = max_bytes.saturating_sub(FRAMING_OVERHEAD);
    let mut git_start = 0usize;
    let mut ord_start = 0usize;
    let mut git_bytes: usize = git_items.iter().map(|(_, _, sz)| *sz).sum();
    let mut ord_bytes: usize = ord_items.iter().map(|(_, _, sz)| *sz).sum();

    // Deterministically evict oldest entries from the front until the encoded
    // file fits within `max_bytes`, alternating proportionally by dropping from
    // whichever table currently consumes more bytes.
    while git_bytes.saturating_add(ord_bytes) > payload_budget {
        let drop_git = match (git_start < git_items.len(), ord_start < ord_items.len()) {
            (true, true) => git_bytes >= ord_bytes,
            (true, false) => true,
            (false, true) => false,
            (false, false) => break,
        };
        if drop_git {
            if let Some((_, _, sz)) = git_items.get(git_start) {
                git_bytes = git_bytes.saturating_sub(*sz);
            }
            git_start = git_start.saturating_add(1);
        } else {
            if let Some((_, _, sz)) = ord_items.get(ord_start) {
                ord_bytes = ord_bytes.saturating_sub(*sz);
            }
            ord_start = ord_start.saturating_add(1);
        }
    }

    let kept_git = git_items.get(git_start..).unwrap_or(&[]);
    let kept_ord = ord_items.get(ord_start..).unwrap_or(&[]);
    let total_len = FRAMING_OVERHEAD
        .saturating_add(git_bytes)
        .saturating_add(ord_bytes);
    let mut out = Vec::with_capacity(total_len);

    let (max_entries, max_path_bytes, max_depth) = TreeBudget::limits();
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&(max_entries as u64).to_le_bytes());
    out.extend_from_slice(&(max_path_bytes as u64).to_le_bytes());
    out.extend_from_slice(&(max_depth as u64).to_le_bytes());

    let git_count = u32::try_from(kept_git.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&git_count.to_le_bytes());
    for ((git_id, skip_invalid), stats, _) in kept_git.iter().take(git_count as usize) {
        encode_git_id(&mut out, git_id);
        out.push(u8::from(*skip_invalid));
        encode_stats(&mut out, **stats);
    }

    let ord_count = u32::try_from(kept_ord.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&ord_count.to_le_bytes());
    for (tree_id, summary, _) in kept_ord.iter().take(ord_count as usize) {
        encode_object_id(&mut out, tree_id);
        encode_stats(&mut out, summary.stats);
        let attr_count = u32::try_from(summary.attr_files.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&attr_count.to_le_bytes());
        for (dir, blob_id) in summary.attr_files.iter().take(attr_count as usize) {
            let dir_len = u32::try_from(dir.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&dir_len.to_le_bytes());
            out.extend_from_slice(dir.get(..dir_len as usize).unwrap_or(&[]));
            encode_object_id(&mut out, blob_id);
        }
    }

    out.extend_from_slice(CACHE_END_MARKER);
    out
}

fn decode_cache(
    bytes: &[u8],
    max_git_entries: usize,
    max_ord_entries: usize,
) -> Option<TreeSummaryCache> {
    if bytes.len() < FRAMING_OVERHEAD {
        return None;
    }
    let mut cursor = bytes;
    if take_bytes(&mut cursor, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    let (expected_entries, expected_path_bytes, expected_depth) = TreeBudget::limits();
    let max_entries = usize::try_from(take_u64(&mut cursor)?).ok()?;
    let max_path_bytes = usize::try_from(take_u64(&mut cursor)?).ok()?;
    let max_depth = usize::try_from(take_u64(&mut cursor)?).ok()?;
    if max_entries != expected_entries
        || max_path_bytes != expected_path_bytes
        || max_depth != expected_depth
    {
        return None;
    }

    let git_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    if git_count > max_git_entries {
        return None;
    }
    let mut git_trees = BoundedTable::default();
    for _ in 0..git_count {
        let git_id = decode_git_id(&mut cursor)?;
        let skip_invalid = match *take_bytes(&mut cursor, 1)?.first()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let stats = decode_stats(&mut cursor)?;
        stats.check_at(0, 0).ok()?;
        git_trees.insert((git_id, skip_invalid), stats, max_git_entries);
    }

    let ord_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    if ord_count > max_ord_entries {
        return None;
    }
    let mut ord_trees = BoundedTable::default();
    for _ in 0..ord_count {
        let tree_id = decode_object_id(&mut cursor)?;
        let stats = decode_stats(&mut cursor)?;
        stats.check_at(0, 0).ok()?;
        let attr_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
        if attr_count > stats.entries() {
            return None;
        }
        let mut attr_files = Vec::new();
        attr_files.try_reserve_exact(attr_count).ok()?;
        for _ in 0..attr_count {
            let dir_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
            if dir_len > expected_path_bytes {
                return None;
            }
            let dir = take_bytes(&mut cursor, dir_len)?.to_vec();
            let blob_id = decode_object_id(&mut cursor)?;
            attr_files.push((dir, blob_id));
        }
        ord_trees.insert(
            tree_id,
            TreeAttrSummary { stats, attr_files },
            max_ord_entries,
        );
    }

    if take_bytes(&mut cursor, CACHE_END_MARKER.len())? != CACHE_END_MARKER {
        return None;
    }
    if !cursor.is_empty() {
        return None;
    }

    Some(TreeSummaryCache {
        git_trees,
        ord_trees,
        dirty: false,
    })
}

fn encode_stats(out: &mut Vec<u8>, stats: TreeStats) {
    out.extend_from_slice(&(stats.entries() as u64).to_le_bytes());
    out.extend_from_slice(&(stats.path_bytes() as u64).to_le_bytes());
    out.extend_from_slice(&(stats.max_depth() as u64).to_le_bytes());
}

fn decode_stats(cursor: &mut &[u8]) -> Option<TreeStats> {
    let entries = usize::try_from(take_u64(cursor)?).ok()?;
    let path_bytes = usize::try_from(take_u64(cursor)?).ok()?;
    let max_depth = usize::try_from(take_u64(cursor)?).ok()?;
    Some(TreeStats::from_parts(entries, path_bytes, max_depth))
}

fn encode_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    let tag = match id.alg() {
        HashAlgorithm::Sha384 => 0u8,
        HashAlgorithm::Sha512 => 1u8,
    };
    out.push(tag);
    out.extend_from_slice(id.digest());
}

fn decode_object_id(cursor: &mut &[u8]) -> Option<ObjectId> {
    let tag = *take_bytes(cursor, 1)?.first()?;
    let alg = match tag {
        0 => HashAlgorithm::Sha384,
        1 => HashAlgorithm::Sha512,
        _ => return None,
    };
    let digest = take_bytes(cursor, alg.len())?;
    ObjectId::from_digest(alg, digest).ok()
}

fn encode_git_id(out: &mut Vec<u8>, id: &GitId) {
    let tag = match id.format() {
        ObjectFormat::Sha1 => 0u8,
        ObjectFormat::Sha256 => 1u8,
    };
    out.push(tag);
    out.extend_from_slice(id.bytes());
}

fn decode_git_id(cursor: &mut &[u8]) -> Option<GitId> {
    let tag = *take_bytes(cursor, 1)?.first()?;
    let format = match tag {
        0 => ObjectFormat::Sha1,
        1 => ObjectFormat::Sha256,
        _ => return None,
    };
    let bytes = take_bytes(cursor, format.digest_len())?;
    GitId::new(format, bytes).ok()
}

fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if cursor.len() < len {
        return None;
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Some(head)
}

fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = take_bytes(cursor, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn take_u64(cursor: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take_bytes(cursor, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests;
