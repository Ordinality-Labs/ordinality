//! Append-only delta journal (`.ord/tree-stats.cache.journal`) for
//! [`super::TreeStatsIndex`].
//!
//! Layout (all multi-byte integers are little-endian to match
//! `.ord/tree-stats.cache`):
//! - Fixed 24-byte header bound to the current base `.ord/tree-stats.cache`
//!   generation:
//!   - 8-byte magic `b"ORDTSJ\x00\x01"`
//!   - `base_len: u64` (exact byte length of `.ord/tree-stats.cache`)
//!   - `base_crc32c: u32` (trailing CRC32C of `.ord/tree-stats.cache`)
//!   - `header_crc32c: u32` (CRC32C of the preceding 20 bytes)
//! - One or more checksummed delta frames:
//!   - `payload_len: u32`
//!   - `payload: [u8; payload_len]` (`count: u32` followed by `count` encoded
//!     `(ObjectId, TreeStatsRecord)` entries)
//!   - `frame_crc32c: u32` (CRC32C of `payload_len || payload`)
//!
//! Both `.ord/tree-stats.cache` and `.ord/tree-stats.cache.journal` are
//! strictly non-authoritative derived caches with zero `fsync` overhead. Any
//! I/O, magic, CRC32C, generation-mismatch, or budget error degrades cleanly
//! without returning an error.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::temp_name::{create_prefixed_temp_file, TREE_STATS_CACHE_JOURNAL_TEMP_PREFIX};

use super::stats_index::{
    ConflictState, TreeStatsRecord, MAX_PERSISTED_TREE_STATS_ENTRIES, MAX_STATS_INDEX_BYTES,
    TREE_STATS_CACHE_FILE,
};
use super::stats_v4::{parse_v4_header, STATS_INDEX_MAGIC_V3, V4_HEADER_LEN};
use super::TreeStats;

/// File name of the delta journal inside `.ord/`.
pub(crate) const TREE_STATS_CACHE_JOURNAL_FILE: &str = "tree-stats.cache.journal";

/// Magic header and schema version for `.ord/tree-stats.cache.journal`.
const STATS_JOURNAL_MAGIC: &[u8; 8] = b"ORDTSJ\x00\x01";

/// Fixed journal header size in bytes (`magic[8] || base_len[8] || base_crc32c[4] || header_crc32c[4]`).
pub(super) const STATS_JOURNAL_HEADER_LEN: usize = 24;

/// Minimum valid `.ord/tree-stats.cache` file size (`magic[8] + count[4] + crc32c[4]`).
const BASE_SNAPSHOT_MIN_LEN: u64 = 16;

/// Maximum number of frames in `.ord/tree-stats.cache.journal` before
/// compacting into a fresh atomic `.ord/tree-stats.cache`.
pub(crate) const STATS_JOURNAL_MAX_FRAMES: usize = 64;

/// Maximum byte size of `.ord/tree-stats.cache.journal` before compacting into
/// a fresh atomic `.ord/tree-stats.cache` (512 KiB).
pub(crate) const STATS_JOURNAL_MAX_BYTES: u64 = 512 * 1024;

/// Generation identity of an on-disk `.ord/tree-stats.cache` base snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BaseSnapshotMeta {
    pub(super) len: u64,
    pub(super) crc32c: u32,
}

/// Outcome of inspecting an existing `.ord/tree-stats.cache.journal` before
/// deciding whether to append another delta frame or compact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JournalInspect {
    /// Header matches `base` and all existing frames are intact with no
    /// trailing garbage.
    Valid { frames: usize },
    /// Header mismatches `base`, is corrupt/empty, has a truncated/corrupt
    /// frame, or has already reached the frame limit.
    NeedsCompaction,
}

/// Returns the sibling `.journal` path corresponding to an explicit base
/// `tree-stats.cache` file path.
pub(crate) fn journal_path_for(base_path: &Path) -> PathBuf {
    let mut os = base_path.as_os_str().to_os_string();
    os.push(".journal");
    PathBuf::from(os)
}

/// Probes a v4 `.ord/tree-stats.cache` in O(1) I/O (48-byte header read) to
/// extract its generation metadata `(base_len, generation_crc32c)` without
/// reading the full file. Legacy v3 files return `None` so the next write
/// compacts and upgrades them to v4.
pub(super) fn probe_base_snapshot(base_path: &Path) -> Option<BaseSnapshotMeta> {
    let mut file = File::open(base_path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    let min_len = u64::try_from(V4_HEADER_LEN).ok()?;
    if !(min_len..=MAX_STATS_INDEX_BYTES).contains(&len) {
        return None;
    }
    let mut hdr = [0u8; V4_HEADER_LEN];
    file.read_exact(&mut hdr).ok()?;
    let header = parse_v4_header(&hdr, len)?;
    Some(header.base_meta())
}

/// Encodes the 24-byte journal header bound to `base`.
pub(super) fn encode_header(base: BaseSnapshotMeta) -> [u8; STATS_JOURNAL_HEADER_LEN] {
    let mut hdr = [0u8; STATS_JOURNAL_HEADER_LEN];
    hdr[..8].copy_from_slice(STATS_JOURNAL_MAGIC);
    hdr[8..16].copy_from_slice(&base.len.to_le_bytes());
    hdr[16..20].copy_from_slice(&base.crc32c.to_le_bytes());
    let crc = pqvcs_kernel::crc32c(&hdr[..20]);
    hdr[20..24].copy_from_slice(&crc.to_le_bytes());
    hdr
}

/// Validates and decodes the 24-byte journal header, returning the bound
/// [`BaseSnapshotMeta`] and the remaining frame bytes.
fn decode_header(bytes: &[u8]) -> Option<(BaseSnapshotMeta, &[u8])> {
    let (hdr, rest) = bytes.split_at_checked(STATS_JOURNAL_HEADER_LEN)?;
    if hdr.get(..8)? != STATS_JOURNAL_MAGIC {
        return None;
    }
    let expected_crc = u32::from_le_bytes(hdr.get(20..24)?.try_into().ok()?);
    if pqvcs_kernel::crc32c(hdr.get(..20)?) != expected_crc {
        return None;
    }
    let len = u64::from_le_bytes(hdr.get(8..16)?.try_into().ok()?);
    let crc32c = u32::from_le_bytes(hdr.get(16..20)?.try_into().ok()?);
    Some((BaseSnapshotMeta { len, crc32c }, rest))
}

/// Encodes one checksummed journal frame (`payload_len || payload || crc32c`)
/// containing `records` in oldest-to-newest order.
pub(super) fn encode_frame(records: &[(ObjectId, TreeStatsRecord)]) -> Option<Vec<u8>> {
    if records.is_empty() || records.len() > MAX_PERSISTED_TREE_STATS_ENTRIES {
        return None;
    }
    let count = u32::try_from(records.len()).ok()?;
    let mut frame = Vec::with_capacity(records.len().saturating_mul(87).saturating_add(12));
    // Reserve 4 bytes for `payload_len`.
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&count.to_le_bytes());
    for (id, record) in records {
        encode_record(&mut frame, id, *record)?;
    }
    let payload_len = u32::try_from(frame.len().checked_sub(4)?).ok()?;
    frame
        .get_mut(..4)?
        .copy_from_slice(&payload_len.to_le_bytes());
    let crc = pqvcs_kernel::crc32c(&frame);
    frame.extend_from_slice(&crc.to_le_bytes());
    Some(frame)
}

/// Parses and CRC32C-verifies one frame from the front of `rest`, returning
/// `(payload, next_rest)` when valid.
fn split_valid_frame(rest: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len_slice, after_len) = rest.split_at_checked(4)?;
    let payload_len = usize::try_from(u32::from_le_bytes(len_slice.try_into().ok()?)).ok()?;
    let (payload, after_payload) = after_len.split_at_checked(payload_len)?;
    let (crc_slice, next_rest) = after_payload.split_at_checked(4)?;
    let expected_crc = u32::from_le_bytes(crc_slice.try_into().ok()?);
    let covered = rest.get(..payload_len.checked_add(4)?)?;
    if pqvcs_kernel::crc32c(covered) != expected_crc {
        return None;
    }
    Some((payload, next_rest))
}

/// Inspects an existing journal buffer against `base` to determine whether a
/// new frame may be appended safely or whether full compaction is required.
pub(super) fn inspect_journal(bytes: &[u8], base: BaseSnapshotMeta) -> JournalInspect {
    let Some((hdr_base, mut rest)) = decode_header(bytes) else {
        return JournalInspect::NeedsCompaction;
    };
    if hdr_base != base || rest.is_empty() {
        return JournalInspect::NeedsCompaction;
    }
    let mut frames = 0usize;
    while !rest.is_empty() {
        let Some((payload, next_rest)) = split_valid_frame(rest) else {
            return JournalInspect::NeedsCompaction;
        };
        if validate_records_payload(payload).is_none() {
            return JournalInspect::NeedsCompaction;
        }
        frames = frames.saturating_add(1);
        if frames >= STATS_JOURNAL_MAX_FRAMES {
            return JournalInspect::NeedsCompaction;
        }
        rest = next_rest;
    }
    JournalInspect::Valid { frames }
}

/// Attempts to persist `records` by creating or appending a single checksummed
/// frame to `dir/tree-stats.cache.journal` without reading or rewriting the
/// base `dir/tree-stats.cache` snapshot.
///
/// Returns `true` when the delta frame was persisted, or `false` when the
/// caller should fall back to full atomic compaction.
pub(super) fn try_append_journal(dir: &Path, records: &[(ObjectId, TreeStatsRecord)]) -> bool {
    let base_path = dir.join(TREE_STATS_CACHE_FILE);
    let Some(base_meta) = probe_base_snapshot(&base_path) else {
        return false;
    };
    let Some(frame) = encode_frame(records) else {
        return false;
    };
    let Ok(frame_len) = u64::try_from(frame.len()) else {
        return false;
    };
    let jpath = dir.join(TREE_STATS_CACHE_JOURNAL_FILE);
    match fs::metadata(&jpath) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let new_len = (STATS_JOURNAL_HEADER_LEN as u64).saturating_add(frame_len);
            if new_len > STATS_JOURNAL_MAX_BYTES
                || base_meta.len.saturating_add(new_len) > MAX_STATS_INDEX_BYTES
            {
                return false;
            }
            let header = encode_header(base_meta);
            let Ok((temp_path, mut file)) =
                create_prefixed_temp_file(dir, TREE_STATS_CACHE_JOURNAL_TEMP_PREFIX)
            else {
                return false;
            };
            let written = file
                .write_all(&header)
                .and_then(|()| file.write_all(&frame));
            drop(file);
            if written.is_err() || rename_with_retry(&temp_path, &jpath).is_err() {
                let _ = fs::remove_file(&temp_path);
                return false;
            }
            true
        }
        Ok(meta) if meta.is_file() => {
            let new_len = meta.len().saturating_add(frame_len);
            if new_len > STATS_JOURNAL_MAX_BYTES
                || base_meta.len.saturating_add(new_len) > MAX_STATS_INDEX_BYTES
            {
                return false;
            }
            let Ok(BoundedFile::Bytes(jbytes)) = read_bounded(&jpath, STATS_JOURNAL_MAX_BYTES)
            else {
                return false;
            };
            match inspect_journal(&jbytes, base_meta) {
                JournalInspect::Valid { frames }
                    if frames.saturating_add(1) <= STATS_JOURNAL_MAX_FRAMES =>
                {
                    let Ok(mut file) = OpenOptions::new().append(true).open(&jpath) else {
                        return false;
                    };
                    file.write_all(&frame).is_ok()
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// Replays all valid leading frames of `bytes` whose header matches `base`,
/// streaming each `(ObjectId, TreeStats, ConflictState)` to `on_record` in
/// disk order.
///
/// Stops cleanly at the first truncated or corrupted frame without returning
/// an error, preserving all earlier valid frames.
pub(super) fn replay_journal_into(
    bytes: &[u8],
    base: BaseSnapshotMeta,
    mut on_record: impl FnMut(ObjectId, TreeStats, ConflictState),
) {
    let Some((hdr_base, mut rest)) = decode_header(bytes) else {
        return;
    };
    if hdr_base != base {
        return;
    }
    while !rest.is_empty() {
        let Some((payload, next_rest)) = split_valid_frame(rest) else {
            break;
        };
        // Validate the entire frame payload before emitting any records so a
        // malformed frame is never partially applied.
        if validate_records_payload(payload).is_none() {
            break;
        }
        if decode_records_payload(payload, &mut on_record).is_none() {
            break;
        }
        rest = next_rest;
    }
}

pub(super) fn encode_record(
    out: &mut Vec<u8>,
    id: &ObjectId,
    record: TreeStatsRecord,
) -> Option<()> {
    out.push(alg_to_tag(id.alg()));
    out.extend_from_slice(id.digest());
    out.extend_from_slice(&(u64::try_from(record.stats.entries).ok()?).to_le_bytes());
    out.extend_from_slice(&(u64::try_from(record.stats.path_bytes).ok()?).to_le_bytes());
    out.extend_from_slice(&(u32::try_from(record.stats.max_depth).ok()?).to_le_bytes());
    out.push(u8::from(record.stats.max_depth_exact));
    out.push(conflict_state_to_tag(record.conflict));
    Some(())
}

struct ParsedRecord<'a> {
    alg: HashAlgorithm,
    digest: &'a [u8],
    stats: TreeStats,
    conflict: ConflictState,
    rest: &'a [u8],
}

fn parse_record(rest: &[u8]) -> Option<ParsedRecord<'_>> {
    let (&alg_tag, after_tag) = rest.split_first()?;
    let alg = tag_to_alg(alg_tag)?;
    let (digest, after_digest) = after_tag.split_at_checked(alg_digest_len(alg))?;
    let (entries_b, after_entries) = after_digest.split_at_checked(8)?;
    let (path_bytes_b, after_pb) = after_entries.split_at_checked(8)?;
    let (depth_b, after_depth) = after_pb.split_at_checked(4)?;
    let (&exact_tag, after_exact) = after_depth.split_first()?;
    let max_depth_exact = match exact_tag {
        0 => false,
        1 => true,
        _ => return None,
    };
    let (&conflict_tag, next_rest) = after_exact.split_first()?;
    let conflict = tag_to_conflict_state(conflict_tag)?;
    let entries = usize::try_from(u64::from_le_bytes(entries_b.try_into().ok()?)).ok()?;
    let path_bytes = usize::try_from(u64::from_le_bytes(path_bytes_b.try_into().ok()?)).ok()?;
    let max_depth = usize::try_from(u32::from_le_bytes(depth_b.try_into().ok()?)).ok()?;
    let stats =
        TreeStats::from_verified_parts_with_exact(entries, path_bytes, max_depth, max_depth_exact)?;
    Some(ParsedRecord {
        alg,
        digest,
        stats,
        conflict,
        rest: next_rest,
    })
}

/// Validates a `count || records...` payload slice without allocating,
/// returning `Some(count)` when every record satisfies all format and budget
/// invariants and no trailing bytes remain.
pub(super) fn validate_records_payload(payload: &[u8]) -> Option<usize> {
    let (count_bytes, mut rest) = payload.split_at_checked(4)?;
    let count = usize::try_from(u32::from_le_bytes(count_bytes.try_into().ok()?)).ok()?;
    if count > MAX_PERSISTED_TREE_STATS_ENTRIES {
        return None;
    }
    for _ in 0..count {
        rest = parse_record(rest)?.rest;
    }
    rest.is_empty().then_some(count)
}

/// Decodes a `count || records...` payload slice in disk order, invoking
/// `on_record` for each decoded entry.
pub(super) fn decode_records_payload(
    payload: &[u8],
    mut on_record: impl FnMut(ObjectId, TreeStats, ConflictState),
) -> Option<()> {
    let (count_bytes, mut rest) = payload.split_at_checked(4)?;
    let count = usize::try_from(u32::from_le_bytes(count_bytes.try_into().ok()?)).ok()?;
    if count > MAX_PERSISTED_TREE_STATS_ENTRIES {
        return None;
    }
    for _ in 0..count {
        let parsed = parse_record(rest)?;
        let id = ObjectId::from_digest(parsed.alg, parsed.digest).ok()?;
        on_record(id, parsed.stats, parsed.conflict);
        rest = parsed.rest;
    }
    rest.is_empty().then_some(())
}

/// Validates a full legacy v3 `.ord/tree-stats.cache` buffer (CRC32C, magic,
/// and every record) without allocating, returning `(base_meta, entry_count, payload)`.
pub(super) fn parse_v3_base_bytes(bytes: &[u8]) -> Option<(BaseSnapshotMeta, usize, &[u8])> {
    if u64::try_from(bytes.len()).ok()? < BASE_SNAPSHOT_MIN_LEN {
        return None;
    }
    let body_len = bytes.len().checked_sub(4)?;
    let (body, crc_bytes) = bytes.split_at_checked(body_len)?;
    let expected_crc = u32::from_le_bytes(crc_bytes.try_into().ok()?);
    if pqvcs_kernel::crc32c(body) != expected_crc {
        return None;
    }
    let (magic, payload) = body.split_at_checked(STATS_INDEX_MAGIC_V3.len())?;
    if magic != STATS_INDEX_MAGIC_V3 {
        return None;
    }
    let count = validate_records_payload(payload)?;
    let len = u64::try_from(bytes.len()).ok()?;
    Some((
        BaseSnapshotMeta {
            len,
            crc32c: expected_crc,
        },
        count,
        payload,
    ))
}

/// Merges two [`TreeStatsRecord`] values for the same `ObjectId`, preserving
/// exact `max_depth` and known conflict states when `(entries, path_bytes)` match.
pub(super) fn merge_stats_records(
    existing: TreeStatsRecord,
    incoming: TreeStatsRecord,
) -> TreeStatsRecord {
    if existing.stats.entries == incoming.stats.entries
        && existing.stats.path_bytes == incoming.stats.path_bytes
    {
        let merged_stats = existing.stats.merge_same_tree(incoming.stats);
        let merged_conflict = match incoming.conflict {
            ConflictState::Unknown => existing.conflict,
            other => other,
        };
        TreeStatsRecord {
            stats: merged_stats,
            conflict: merged_conflict,
        }
    } else {
        incoming
    }
}

fn conflict_state_to_tag(state: ConflictState) -> u8 {
    match state {
        ConflictState::Unknown => 0,
        ConflictState::Clean => 1,
        ConflictState::Conflicted => 2,
    }
}

pub(super) fn tag_to_conflict_state(tag: u8) -> Option<ConflictState> {
    match tag {
        0 => Some(ConflictState::Unknown),
        1 => Some(ConflictState::Clean),
        2 => Some(ConflictState::Conflicted),
        _ => None,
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
