//! Persistent derived local cache (`.ord/git/tag-oid-cache`) storing
//! content-addressed Git tag OID and target-commit metadata derived from
//! immutable Ordinality [`Tag`] objects.
//!
//! This file is a purely derived optimization cache with no format stability
//! guarantee: missing, truncated, oversized, version-mismatched, or corrupt
//! files fail closed and fall back to batched `ObjectStore::get_batch` reads
//! and full hashing.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::tag::Tag;

use super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::tag::parse_git_tag_body;

/// Magic header and internal format version for `.ord/git/tag-oid-cache`.
const CACHE_MAGIC: &[u8; 8] = b"ORDTAG\x00\x01";
/// Trailing end marker proving the file was not zero-filled or tail-truncated.
const CACHE_END_MARKER: &[u8; 8] = b"ORDTGEND";
/// Fixed framing overhead: 8-byte magic + 4-byte entry count + 8-byte end marker.
const FRAMING_OVERHEAD: usize = CACHE_MAGIC.len() + 4 + CACHE_END_MARKER.len();

/// Maximum on-disk size for `.ord/git/tag-oid-cache`.
pub(crate) const MAX_TAG_OID_CACHE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum number of `(ObjectId, ObjectFormat)` tag entries retained on disk.
const MAX_TAG_OID_ENTRIES: usize = 65_536;

const FLAG_HAS_GIT_TAG_BODY: u8 = 0x01;
const FLAG_HAS_RAW_TAG_GIT_ID: u8 = 0x02;
const FLAG_HAS_RAW_TARGET_COMMIT: u8 = 0x04;
const FLAG_ALLOWED_MASK: u8 =
    FLAG_HAS_GIT_TAG_BODY | FLAG_HAS_RAW_TAG_GIT_ID | FLAG_HAS_RAW_TARGET_COMMIT;

#[cfg(debug_assertions)]
std::thread_local! {
    static EXPORT_TAG_BATCH_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static EXPORT_TAG_OBJECTS_LOADED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static STALE_TAG_BATCH_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static STALE_TAG_OBJECTS_LOADED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
pub(crate) fn record_export_tag_batch_read(count: usize) {
    EXPORT_TAG_BATCH_READS.with(|c| c.set(c.get().saturating_add(1)));
    EXPORT_TAG_OBJECTS_LOADED.with(|c| c.set(c.get().saturating_add(count)));
}

#[cfg(debug_assertions)]
pub(crate) fn record_stale_tag_batch_read(count: usize) {
    STALE_TAG_BATCH_READS.with(|c| c.set(c.get().saturating_add(1)));
    STALE_TAG_OBJECTS_LOADED.with(|c| c.set(c.get().saturating_add(count)));
}

#[cfg(all(test, debug_assertions))]
pub(crate) fn take_export_tag_load_counts() -> (usize, usize) {
    let batches = EXPORT_TAG_BATCH_READS.with(|c| c.replace(0));
    let objects = EXPORT_TAG_OBJECTS_LOADED.with(|c| c.replace(0));
    (batches, objects)
}

#[cfg(all(test, debug_assertions))]
pub(crate) fn take_stale_tag_load_counts() -> (usize, usize) {
    let batches = STALE_TAG_BATCH_READS.with(|c| c.replace(0));
    let objects = STALE_TAG_OBJECTS_LOADED.with(|c| c.replace(0));
    (batches, objects)
}

/// Derived Git metadata for a single immutable kernel [`Tag`] object under a
/// specific Git [`ObjectFormat`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TagOidEntry {
    /// Whether `Tag::git_tag_body` is `Some(_)`.
    pub(crate) has_git_tag_body: bool,
    /// Computed Git tag object ID for `git_tag_body` under the key's format.
    pub(crate) raw_tag_git_id: Option<GitId>,
    /// Parsed `object <hex>` target commit ID from `git_tag_body`, if valid.
    pub(crate) raw_target_commit: Option<GitId>,
}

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

    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    fn iter_ordered(&self) -> impl Iterator<Item = (&K, &V)> {
        self.order
            .iter()
            .filter_map(|key| self.map.get(key).map(|value| (key, value)))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Persisted derived cache of kernel `Tag` -> Git tag OID metadata stored at
/// `.ord/git/tag-oid-cache`.
#[derive(Debug, Default)]
pub(crate) struct TagOidCache {
    entries: BoundedTable<(ObjectId, ObjectFormat), TagOidEntry>,
    dirty: bool,
}

impl TagOidCache {
    pub(crate) fn path(repo: &Repo) -> PathBuf {
        repo.dir().join("git").join("tag-oid-cache")
    }

    /// Loads `.ord/git/tag-oid-cache`, returning an empty cache if absent,
    /// oversized, corrupt, truncated, or mismatched in format version.
    pub(crate) fn load(repo: &Repo) -> Self {
        let path = Self::path(repo);
        let Ok(BoundedFile::Bytes(bytes)) = read_bounded(&path, MAX_TAG_OID_CACHE_BYTES) else {
            return Self::default();
        };
        decode_cache(&bytes, MAX_TAG_OID_ENTRIES).unwrap_or_default()
    }

    /// Computes a [`TagOidEntry`] from a decoded kernel [`Tag`] under `format`.
    pub(crate) fn derive(format: ObjectFormat, tag: &Tag) -> TagOidEntry {
        match tag.git_tag_body.as_deref() {
            Some(body) => {
                let raw_tag_git_id = git_object_id(format, GitObjectType::Tag, body);
                let raw_target_commit = parse_git_tag_body(format, body)
                    .ok()
                    .map(|parsed| parsed.object);
                TagOidEntry {
                    has_git_tag_body: true,
                    raw_tag_git_id: Some(raw_tag_git_id),
                    raw_target_commit,
                }
            }
            None => TagOidEntry {
                has_git_tag_body: false,
                raw_tag_git_id: None,
                raw_target_commit: None,
            },
        }
    }

    pub(crate) fn get(&self, tag_id: &ObjectId, format: ObjectFormat) -> Option<&TagOidEntry> {
        self.entries.get(&(tag_id.clone(), format))
    }

    pub(crate) fn insert(&mut self, tag_id: ObjectId, format: ObjectFormat, entry: TagOidEntry) {
        if self
            .entries
            .insert((tag_id, format), entry, MAX_TAG_OID_ENTRIES)
        {
            self.dirty = true;
        }
    }

    /// Persists changes to `.ord/git/tag-oid-cache` atomically if modified,
    /// using unsynced atomic rename and ignoring write errors so ephemeral or
    /// read-only workspaces never abort sync.
    pub(crate) fn save_best_effort(&mut self, repo: &Repo) {
        if !self.dirty {
            return;
        }
        let encoded = encode_cache(&self.entries, MAX_TAG_OID_CACHE_BYTES as usize);
        let path = Self::path(repo);
        // Derived optimization cache: unsynced atomic rename avoids fsync
        // barriers, and the trailing end marker ensures a zero-filled or
        // tail-truncated file after power loss fails closed on load.
        if atomic_write_with_retry(&path, &encoded, WriteDurability::NONE).is_ok() {
            self.dirty = false;
        }
    }
}

fn entry_encoded_len(tag_id: &ObjectId, format: ObjectFormat, entry: &TagOidEntry) -> usize {
    // 1 byte alg tag + digest bytes + 1 byte format tag + 1 byte flags
    let mut len = tag_id.digest().len().saturating_add(3);
    if entry.raw_tag_git_id.is_some() {
        len = len.saturating_add(format.digest_len());
    }
    if entry.raw_target_commit.is_some() {
        len = len.saturating_add(format.digest_len());
    }
    len
}

fn encode_cache(
    entries: &BoundedTable<(ObjectId, ObjectFormat), TagOidEntry>,
    max_bytes: usize,
) -> Vec<u8> {
    let items: Vec<(&(ObjectId, ObjectFormat), &TagOidEntry, usize)> = entries
        .iter_ordered()
        .map(|(k, v)| (k, v, entry_encoded_len(&k.0, k.1, v)))
        .collect();

    let payload_budget = max_bytes.saturating_sub(FRAMING_OVERHEAD);
    let mut start = 0usize;
    let mut total_payload_bytes: usize = items.iter().map(|(_, _, sz)| *sz).sum();

    // Deterministically evict oldest entries from the front until the encoded
    // file fits within `max_bytes`.
    while total_payload_bytes > payload_budget {
        if let Some((_, _, sz)) = items.get(start) {
            total_payload_bytes = total_payload_bytes.saturating_sub(*sz);
            start = start.saturating_add(1);
        } else {
            break;
        }
    }

    let kept = items.get(start..).unwrap_or(&[]);
    let total_len = FRAMING_OVERHEAD.saturating_add(total_payload_bytes);
    let mut out = Vec::with_capacity(total_len);

    out.extend_from_slice(CACHE_MAGIC);
    let count = u32::try_from(kept.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_le_bytes());

    for ((tag_id, format), entry, _) in kept.iter().take(count as usize) {
        encode_object_id(&mut out, tag_id);
        out.push(encode_format(*format));
        let mut flags = 0u8;
        if entry.has_git_tag_body {
            flags |= FLAG_HAS_GIT_TAG_BODY;
        }
        if entry.raw_tag_git_id.is_some() {
            flags |= FLAG_HAS_RAW_TAG_GIT_ID;
        }
        if entry.raw_target_commit.is_some() {
            flags |= FLAG_HAS_RAW_TARGET_COMMIT;
        }
        out.push(flags);
        if let Some(raw_tag_git_id) = &entry.raw_tag_git_id {
            out.extend_from_slice(raw_tag_git_id.bytes());
        }
        if let Some(raw_target_commit) = &entry.raw_target_commit {
            out.extend_from_slice(raw_target_commit.bytes());
        }
    }

    out.extend_from_slice(CACHE_END_MARKER);
    out
}

fn decode_cache(bytes: &[u8], max_entries: usize) -> Option<TagOidCache> {
    if bytes.len() < FRAMING_OVERHEAD {
        return None;
    }
    let mut cursor = bytes;
    if take_bytes(&mut cursor, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }

    let count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    if count > max_entries {
        return None;
    }

    let mut entries = BoundedTable::default();
    for _ in 0..count {
        let tag_id = decode_object_id(&mut cursor)?;
        let format = decode_format(*take_bytes(&mut cursor, 1)?.first()?)?;
        let flags = *take_bytes(&mut cursor, 1)?.first()?;
        if (flags & !FLAG_ALLOWED_MASK) != 0 {
            return None;
        }
        let has_git_tag_body = (flags & FLAG_HAS_GIT_TAG_BODY) != 0;
        let has_raw_tag_git_id = (flags & FLAG_HAS_RAW_TAG_GIT_ID) != 0;
        let has_raw_target_commit = (flags & FLAG_HAS_RAW_TARGET_COMMIT) != 0;

        // Validate field invariants so corrupt cache entries fail closed.
        if !has_git_tag_body && (has_raw_tag_git_id || has_raw_target_commit) {
            return None;
        }
        if has_git_tag_body && !has_raw_tag_git_id {
            return None;
        }

        let raw_tag_git_id = if has_raw_tag_git_id {
            let digest = take_bytes(&mut cursor, format.digest_len())?;
            Some(GitId::new(format, digest).ok()?)
        } else {
            None
        };
        let raw_target_commit = if has_raw_target_commit {
            let digest = take_bytes(&mut cursor, format.digest_len())?;
            Some(GitId::new(format, digest).ok()?)
        } else {
            None
        };

        entries.insert(
            (tag_id, format),
            TagOidEntry {
                has_git_tag_body,
                raw_tag_git_id,
                raw_target_commit,
            },
            max_entries,
        );
    }

    if take_bytes(&mut cursor, CACHE_END_MARKER.len())? != CACHE_END_MARKER {
        return None;
    }
    if !cursor.is_empty() {
        return None;
    }

    Some(TagOidCache {
        entries,
        dirty: false,
    })
}

fn encode_format(format: ObjectFormat) -> u8 {
    match format {
        ObjectFormat::Sha1 => 0,
        ObjectFormat::Sha256 => 1,
    }
}

fn decode_format(tag: u8) -> Option<ObjectFormat> {
    match tag {
        0 => Some(ObjectFormat::Sha1),
        1 => Some(ObjectFormat::Sha256),
        _ => None,
    }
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

#[cfg(test)]
mod tests;
