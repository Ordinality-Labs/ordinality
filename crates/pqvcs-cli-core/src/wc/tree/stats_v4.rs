//! Version 4 sorted, block-checksummed `.ord/tree-stats.cache` format and lazy
//! point-lookup loader for [`super::TreeCache`].
//!
//! Layout (all multi-byte integers are little-endian):
//! - Fixed 48-byte header:
//!   - `[0..8]`: magic `b"ORDTST\x00\x04"`
//!   - `[8..12]`: `block_records: u32` (records per block, default 64)
//!   - `[12..16]`: `total_count: u32` (`sha384_count + sha512_count`)
//!   - `[16..20]`: `sha384_count: u32`
//!   - `[20..28]`: `sha384_offset: u64`
//!   - `[28..32]`: `sha512_count: u32`
//!   - `[32..40]`: `sha512_offset: u64`
//!   - `[40..44]`: `generation_crc32c: u32` (CRC32C over `header[0..40]` and all
//!     block CRC32C values in file order)
//!   - `[44..48]`: `header_crc32c: u32` (CRC32C over `header[0..44]`)
//! - Per-algorithm fixed-stride sections (SHA-384 then SHA-512), each sorted
//!   strictly ascending by `digest`:
//!   - Divided into blocks of `block_records` records (the final block may have
//!     `1..=block_records` records).
//!   - Each record stores:
//!     `digest[48|64] || entries[8] || path_bytes[8] || max_depth[4] || max_depth_exact[1] || conflict[1] || lru_rank[4]`.
//!   - Each block is immediately followed by its 4-byte `block_crc32c` covering
//!     the block's record bytes.
//!
//! Point lookups read only the 48-byte header and O(log N) touched blocks,
//! verifying each touched block's CRC32C without reading or decoding the full
//! file. After [`LOCAL_STATS_HYDRATION_THRESHOLD`] cumulative disk point
//! lookups on one `TreeCache`, the remaining base entries are hydrated into
//! memory once so bulk workloads retain O(1) lookup speed.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::stats_index::{
    ConflictState, TreeStatsRecord, MAX_PERSISTED_TREE_STATS_ENTRIES, MAX_STATS_INDEX_BYTES,
};
use super::stats_journal::{
    decode_records_payload, journal_path_for, merge_stats_records, parse_v3_base_bytes,
    replay_journal_into, tag_to_conflict_state, BaseSnapshotMeta, STATS_JOURNAL_HEADER_LEN,
};
use super::{TreeCache, TreeStats};

/// Magic header and schema version for v4 `.ord/tree-stats.cache`.
pub(super) const STATS_INDEX_MAGIC_V4: &[u8; 8] = b"ORDTST\x00\x04";

/// Legacy v3 magic header for `.ord/tree-stats.cache`.
pub(super) const STATS_INDEX_MAGIC_V3: &[u8; 8] = b"ORDTST\x00\x03";

/// Fixed v4 header length in bytes.
pub(super) const V4_HEADER_LEN: usize = 48;

/// Default number of records per CRC32C-checksummed block in v4 files.
pub(super) const V4_BLOCK_RECORDS: u32 = 64;

/// Maximum accepted `block_records` value when reading a v4 header.
const V4_MAX_BLOCK_RECORDS: u32 = 1024;

/// Fixed non-digest payload length per v4 record:
/// `entries(8) + path_bytes(8) + max_depth(4) + exact(1) + conflict(1) + lru_rank(4)`.
const V4_RECORD_META_LEN: usize = 26;

/// Fixed SHA-384 record stride in bytes (`48 + 26`).
const V4_SHA384_RECORD_LEN: usize = 48 + V4_RECORD_META_LEN;

/// Fixed SHA-512 record stride in bytes (`64 + 26`).
const V4_SHA512_RECORD_LEN: usize = 64 + V4_RECORD_META_LEN;

/// Cumulative disk point lookups on one [`TreeCache`] before hydrating the
/// remaining base snapshot into memory for O(1) bulk lookups.
pub(crate) const LOCAL_STATS_HYDRATION_THRESHOLD: usize = 32;

/// Validated metadata decoded from a v4 `.ord/tree-stats.cache` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct V4Header {
    pub(super) block_records: u32,
    pub(super) total_count: u32,
    pub(super) sha384_count: u32,
    pub(super) sha384_offset: u64,
    pub(super) sha512_count: u32,
    pub(super) sha512_offset: u64,
    pub(super) generation_crc32c: u32,
    pub(super) file_len: u64,
}

impl V4Header {
    pub(super) const fn base_meta(self) -> BaseSnapshotMeta {
        BaseSnapshotMeta {
            len: self.file_len,
            crc32c: self.generation_crc32c,
        }
    }

    const fn section(self, alg: HashAlgorithm) -> (usize, u64, usize, usize) {
        match alg {
            HashAlgorithm::Sha384 => (
                self.sha384_count as usize,
                self.sha384_offset,
                48,
                V4_SHA384_RECORD_LEN,
            ),
            HashAlgorithm::Sha512 => (
                self.sha512_count as usize,
                self.sha512_offset,
                64,
                V4_SHA512_RECORD_LEN,
            ),
        }
    }
}

fn section_byte_len(count: u32, record_stride: usize, block_records: u32) -> Option<u64> {
    if count == 0 {
        return Some(0);
    }
    let blocks = u64::from(count.div_ceil(block_records));
    let data_bytes = u64::from(count).checked_mul(u64::try_from(record_stride).ok()?)?;
    let crc_bytes = blocks.checked_mul(4)?;
    data_bytes.checked_add(crc_bytes)
}

/// Validates a 48-byte v4 header against the observed `file_len`.
pub(super) fn parse_v4_header(hdr: &[u8; V4_HEADER_LEN], file_len: u64) -> Option<V4Header> {
    if hdr.get(..8)? != STATS_INDEX_MAGIC_V4 {
        return None;
    }
    let expected_hdr_crc = u32::from_le_bytes(hdr.get(44..48)?.try_into().ok()?);
    if pqvcs_kernel::crc32c(hdr.get(..44)?) != expected_hdr_crc {
        return None;
    }
    let block_records = u32::from_le_bytes(hdr.get(8..12)?.try_into().ok()?);
    if block_records == 0 || block_records > V4_MAX_BLOCK_RECORDS {
        return None;
    }
    let total_count = u32::from_le_bytes(hdr.get(12..16)?.try_into().ok()?);
    if usize::try_from(total_count).ok()? > MAX_PERSISTED_TREE_STATS_ENTRIES {
        return None;
    }
    let sha384_count = u32::from_le_bytes(hdr.get(16..20)?.try_into().ok()?);
    let sha384_offset = u64::from_le_bytes(hdr.get(20..28)?.try_into().ok()?);
    let sha512_count = u32::from_le_bytes(hdr.get(28..32)?.try_into().ok()?);
    let sha512_offset = u64::from_le_bytes(hdr.get(32..40)?.try_into().ok()?);
    let generation_crc32c = u32::from_le_bytes(hdr.get(40..44)?.try_into().ok()?);

    if sha384_count.checked_add(sha512_count)? != total_count {
        return None;
    }
    let expected_sha384_offset = u64::try_from(V4_HEADER_LEN).ok()?;
    let sha384_bytes = section_byte_len(sha384_count, V4_SHA384_RECORD_LEN, block_records)?;
    let expected_sha512_offset = expected_sha384_offset.checked_add(sha384_bytes)?;
    let sha512_bytes = section_byte_len(sha512_count, V4_SHA512_RECORD_LEN, block_records)?;
    let expected_file_len = expected_sha512_offset.checked_add(sha512_bytes)?;

    if sha384_offset != expected_sha384_offset
        || sha512_offset != expected_sha512_offset
        || file_len != expected_file_len
        || file_len > MAX_STATS_INDEX_BYTES
    {
        return None;
    }

    Some(V4Header {
        block_records,
        total_count,
        sha384_count,
        sha384_offset,
        sha512_count,
        sha512_offset,
        generation_crc32c,
        file_len,
    })
}

fn conflict_tag(state: ConflictState) -> u8 {
    match state {
        ConflictState::Unknown => 0,
        ConflictState::Clean => 1,
        ConflictState::Conflicted => 2,
    }
}

fn encode_v4_record(
    out: &mut Vec<u8>,
    digest: &[u8],
    record: TreeStatsRecord,
    lru_rank: u32,
) -> Option<()> {
    out.extend_from_slice(digest);
    out.extend_from_slice(&u64::try_from(record.stats.entries).ok()?.to_le_bytes());
    out.extend_from_slice(&u64::try_from(record.stats.path_bytes).ok()?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(record.stats.max_depth).ok()?.to_le_bytes());
    out.push(u8::from(record.stats.max_depth_exact));
    out.push(conflict_tag(record.conflict));
    out.extend_from_slice(&lru_rank.to_le_bytes());
    Some(())
}

fn decode_v4_record(bytes: &[u8], digest_len: usize) -> Option<(&[u8], TreeStatsRecord, u32)> {
    let (digest, meta) = bytes.split_at_checked(digest_len)?;
    let (entries_b, rest) = meta.split_at_checked(8)?;
    let (path_bytes_b, rest) = rest.split_at_checked(8)?;
    let (depth_b, rest) = rest.split_at_checked(4)?;
    let (&exact_tag, rest) = rest.split_first()?;
    let max_depth_exact = match exact_tag {
        0 => false,
        1 => true,
        _ => return None,
    };
    let (&conflict_tag, rest) = rest.split_first()?;
    let conflict = tag_to_conflict_state(conflict_tag)?;
    let (rank_b, tail) = rest.split_at_checked(4)?;
    if !tail.is_empty() {
        return None;
    }
    let entries = usize::try_from(u64::from_le_bytes(entries_b.try_into().ok()?)).ok()?;
    let path_bytes = usize::try_from(u64::from_le_bytes(path_bytes_b.try_into().ok()?)).ok()?;
    let max_depth = usize::try_from(u32::from_le_bytes(depth_b.try_into().ok()?)).ok()?;
    let lru_rank = u32::from_le_bytes(rank_b.try_into().ok()?);
    let stats =
        TreeStats::from_verified_parts_with_exact(entries, path_bytes, max_depth, max_depth_exact)?;
    Some((digest, TreeStatsRecord { stats, conflict }, lru_rank))
}

/// Encodes `ordered` entries (oldest-to-newest LRU recency order) into the v4
/// sorted, block-checksummed `.ord/tree-stats.cache` binary format.
pub(super) fn encode_v4(ordered: &[(&ObjectId, TreeStatsRecord)]) -> Option<Vec<u8>> {
    if ordered.len() > MAX_PERSISTED_TREE_STATS_ENTRIES {
        return None;
    }
    let mut sha384: Vec<(&[u8], TreeStatsRecord, u32)> = Vec::new();
    let mut sha512: Vec<(&[u8], TreeStatsRecord, u32)> = Vec::new();
    for (rank, &(id, record)) in ordered.iter().enumerate() {
        let lru_rank = u32::try_from(rank).ok()?;
        match id.alg() {
            HashAlgorithm::Sha384 => sha384.push((id.digest(), record, lru_rank)),
            HashAlgorithm::Sha512 => sha512.push((id.digest(), record, lru_rank)),
        }
    }
    sha384.sort_unstable_by(|a, b| a.0.cmp(b.0));
    sha512.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let total_count = u32::try_from(ordered.len()).ok()?;
    let sha384_count = u32::try_from(sha384.len()).ok()?;
    let sha512_count = u32::try_from(sha512.len()).ok()?;
    let sha384_offset = u64::try_from(V4_HEADER_LEN).ok()?;
    let sha384_bytes = section_byte_len(sha384_count, V4_SHA384_RECORD_LEN, V4_BLOCK_RECORDS)?;
    let sha512_offset = sha384_offset.checked_add(sha384_bytes)?;
    let sha512_bytes = section_byte_len(sha512_count, V4_SHA512_RECORD_LEN, V4_BLOCK_RECORDS)?;
    let total_len = sha512_offset.checked_add(sha512_bytes)?;
    if total_len > MAX_STATS_INDEX_BYTES {
        return None;
    }

    let mut out = Vec::with_capacity(usize::try_from(total_len).ok()?);
    out.resize(V4_HEADER_LEN, 0);

    let mut gen_input = Vec::with_capacity(
        40usize.saturating_add(
            usize::try_from(
                sha384_count
                    .div_ceil(V4_BLOCK_RECORDS)
                    .saturating_add(sha512_count.div_ceil(V4_BLOCK_RECORDS)),
            )
            .ok()?
            .saturating_mul(4),
        ),
    );
    gen_input.extend_from_slice(STATS_INDEX_MAGIC_V4);
    gen_input.extend_from_slice(&V4_BLOCK_RECORDS.to_le_bytes());
    gen_input.extend_from_slice(&total_count.to_le_bytes());
    gen_input.extend_from_slice(&sha384_count.to_le_bytes());
    gen_input.extend_from_slice(&sha384_offset.to_le_bytes());
    gen_input.extend_from_slice(&sha512_count.to_le_bytes());
    gen_input.extend_from_slice(&sha512_offset.to_le_bytes());

    let block_len = usize::try_from(V4_BLOCK_RECORDS).ok()?;
    for chunk in sha384.chunks(block_len) {
        let start = out.len();
        for &(digest, record, rank) in chunk {
            encode_v4_record(&mut out, digest, record, rank)?;
        }
        let block_crc = pqvcs_kernel::crc32c(out.get(start..)?);
        out.extend_from_slice(&block_crc.to_le_bytes());
        gen_input.extend_from_slice(&block_crc.to_le_bytes());
    }
    for chunk in sha512.chunks(block_len) {
        let start = out.len();
        for &(digest, record, rank) in chunk {
            encode_v4_record(&mut out, digest, record, rank)?;
        }
        let block_crc = pqvcs_kernel::crc32c(out.get(start..)?);
        out.extend_from_slice(&block_crc.to_le_bytes());
        gen_input.extend_from_slice(&block_crc.to_le_bytes());
    }

    let generation_crc32c = pqvcs_kernel::crc32c(&gen_input);
    out.get_mut(..40)?.copy_from_slice(gen_input.get(..40)?);
    out.get_mut(40..44)?
        .copy_from_slice(&generation_crc32c.to_le_bytes());
    let header_crc32c = pqvcs_kernel::crc32c(out.get(..44)?);
    out.get_mut(44..48)?
        .copy_from_slice(&header_crc32c.to_le_bytes());
    Some(out)
}

/// Decoded v4 records in ascending LRU recency order (oldest to newest).
pub(super) struct DecodedV4 {
    pub(super) base_meta: BaseSnapshotMeta,
    pub(super) entries: Vec<(ObjectId, TreeStatsRecord)>,
}

/// Validates and decodes a full v4 `.ord/tree-stats.cache` buffer, checking the
/// header CRC32C, every block CRC32C, `generation_crc32c`, strict digest
/// ordering, and all record invariants. Returns entries sorted by `lru_rank`
/// ascending (oldest-to-newest).
pub(super) fn parse_v4_bytes(bytes: &[u8]) -> Option<DecodedV4> {
    let file_len = u64::try_from(bytes.len()).ok()?;
    let hdr_bytes: &[u8; V4_HEADER_LEN] = bytes.get(..V4_HEADER_LEN)?.try_into().ok()?;
    let header = parse_v4_header(hdr_bytes, file_len)?;

    let mut ranked: Vec<(u32, ObjectId, TreeStatsRecord)> =
        Vec::with_capacity(usize::try_from(header.total_count).ok()?);
    let mut gen_input = Vec::with_capacity(40);
    gen_input.extend_from_slice(bytes.get(..40)?);

    let block_records = usize::try_from(header.block_records).ok()?;
    for alg in [HashAlgorithm::Sha384, HashAlgorithm::Sha512] {
        let (count, offset, digest_len, stride) = header.section(alg);
        if count == 0 {
            continue;
        }
        let mut cursor = usize::try_from(offset).ok()?;
        let mut remaining = count;
        let mut prev_digest: Option<&[u8]> = None;
        while remaining > 0 {
            let n = remaining.min(block_records);
            let data_len = n.checked_mul(stride)?;
            let data = bytes.get(cursor..cursor.checked_add(data_len)?)?;
            let crc_offset = cursor.checked_add(data_len)?;
            let crc_slice = bytes.get(crc_offset..crc_offset.checked_add(4)?)?;
            let expected_crc = u32::from_le_bytes(crc_slice.try_into().ok()?);
            if pqvcs_kernel::crc32c(data) != expected_crc {
                return None;
            }
            gen_input.extend_from_slice(crc_slice);
            for rec_bytes in data.chunks_exact(stride) {
                let (digest, record, lru_rank) = decode_v4_record(rec_bytes, digest_len)?;
                if let Some(prev) = prev_digest
                    && prev >= digest
                {
                    return None;
                }
                prev_digest = Some(digest);
                let id = ObjectId::from_digest(alg, digest).ok()?;
                ranked.push((lru_rank, id, record));
            }
            cursor = crc_offset.checked_add(4)?;
            remaining = remaining.saturating_sub(n);
        }
    }

    if pqvcs_kernel::crc32c(&gen_input) != header.generation_crc32c {
        return None;
    }

    ranked.sort_unstable_by_key(|&(rank, _, _)| rank);
    let entries = ranked
        .into_iter()
        .map(|(_, id, record)| (id, record))
        .collect();
    Some(DecodedV4 {
        base_meta: header.base_meta(),
        entries,
    })
}

/// Runs an O(log N) binary-search point lookup for `id` in an open v4 file,
/// reading and CRC32C-verifying only touched blocks. Any I/O error, corrupt
/// block checksum, or invalid record degrades cleanly to `None`.
pub(super) fn lookup_v4_record(
    file: &mut File,
    header: V4Header,
    id: &ObjectId,
) -> Option<TreeStatsRecord> {
    let (count, section_offset, digest_len, stride) = header.section(id.alg());
    if count == 0 {
        return None;
    }
    let block_records = usize::try_from(header.block_records).ok()?;
    let num_blocks = count.div_ceil(block_records);
    let full_block_bytes =
        u64::try_from(block_records.checked_mul(stride)?.checked_add(4)?).ok()?;
    let target = id.digest();

    let mut block_buf = vec![0u8; block_records.checked_mul(stride)?.checked_add(4)?];
    let mut lo = 0usize;
    let mut hi = num_blocks;
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        let records_in_block = if mid.saturating_add(1) < num_blocks {
            block_records
        } else {
            count.saturating_sub(mid.saturating_mul(block_records))
        };
        if records_in_block == 0 {
            return None;
        }
        let data_len = records_in_block.checked_mul(stride)?;
        let read_len = data_len.checked_add(4)?;
        let block_offset =
            section_offset.checked_add(u64::try_from(mid).ok()?.checked_mul(full_block_bytes)?)?;
        file.seek(SeekFrom::Start(block_offset)).ok()?;
        let buf = block_buf.get_mut(..read_len)?;
        file.read_exact(buf).ok()?;

        let (data, crc_slice) = buf.split_at_checked(data_len)?;
        let expected_crc = u32::from_le_bytes(crc_slice.try_into().ok()?);
        if pqvcs_kernel::crc32c(data) != expected_crc {
            return None;
        }

        let first_digest = data.get(..digest_len)?;
        if target < first_digest {
            hi = mid;
            continue;
        }
        let last_start = records_in_block.saturating_sub(1).checked_mul(stride)?;
        let last_digest = data.get(last_start..last_start.checked_add(digest_len)?)?;
        if target > last_digest {
            lo = mid.saturating_add(1);
            continue;
        }

        // Target lies within [first_digest, last_digest]: binary-search inside block.
        let mut r_lo = 0usize;
        let mut r_hi = records_in_block;
        while r_lo < r_hi {
            let r_mid = r_lo.saturating_add(r_hi.saturating_sub(r_lo) / 2);
            let rec_start = r_mid.checked_mul(stride)?;
            let rec_slice = data.get(rec_start..rec_start.checked_add(stride)?)?;
            let rec_digest = rec_slice.get(..digest_len)?;
            match target.cmp(rec_digest) {
                Ordering::Less => r_hi = r_mid,
                Ordering::Greater => r_lo = r_mid.saturating_add(1),
                Ordering::Equal => {
                    let (_, record, _) = decode_v4_record(rec_slice, digest_len)?;
                    return Some(record);
                }
            }
        }
        return None;
    }
    None
}

/// Lazily attached on-disk `.ord/tree-stats.cache` (+ `.journal`) backing a
/// [`TreeCache`]. No files are opened until the first cache miss.
pub(super) struct LocalStatsStore {
    base_path: PathBuf,
    state: LocalStatsState,
}

enum LocalStatsState {
    Unopened,
    Open(Box<OpenLocalStats>),
    Exhausted,
}

enum OpenBase {
    V4 { file: File, header: V4Header },
    LegacyV3,
}

struct OpenLocalStats {
    base: OpenBase,
    journal_map: HashMap<ObjectId, TreeStatsRecord>,
    journal_order: Vec<ObjectId>,
    probed_keys: HashSet<ObjectId>,
    disk_lookups: usize,
}

impl LocalStatsStore {
    pub(super) const fn new(base_path: PathBuf) -> Self {
        Self {
            base_path,
            state: LocalStatsState::Unopened,
        }
    }

    #[cfg(test)]
    pub(super) const fn is_unopened(&self) -> bool {
        matches!(self.state, LocalStatsState::Unopened)
    }

    #[cfg(test)]
    pub(super) const fn is_exhausted(&self) -> bool {
        matches!(self.state, LocalStatsState::Exhausted)
    }

    #[cfg(test)]
    pub(super) fn disk_lookups(&self) -> usize {
        match &self.state {
            LocalStatsState::Open(open) => open.disk_lookups,
            LocalStatsState::Unopened | LocalStatsState::Exhausted => 0,
        }
    }
}

fn open_local_stats(base_path: &Path) -> Option<OpenLocalStats> {
    let mut file = File::open(base_path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let file_len = meta.len();
    if !(16..=MAX_STATS_INDEX_BYTES).contains(&file_len) {
        return None;
    }
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).ok()?;
    if &magic == STATS_INDEX_MAGIC_V3 {
        return Some(OpenLocalStats {
            base: OpenBase::LegacyV3,
            journal_map: HashMap::new(),
            journal_order: Vec::new(),
            probed_keys: HashSet::new(),
            disk_lookups: 0,
        });
    }
    if &magic != STATS_INDEX_MAGIC_V4 || file_len < u64::try_from(V4_HEADER_LEN).ok()? {
        return None;
    }
    let mut hdr = [0u8; V4_HEADER_LEN];
    hdr[..8].copy_from_slice(&magic);
    file.read_exact(hdr.get_mut(8..V4_HEADER_LEN)?).ok()?;
    let header = parse_v4_header(&hdr, file_len)?;

    let mut journal_map: HashMap<ObjectId, TreeStatsRecord> = HashMap::new();
    let mut journal_order: Vec<ObjectId> = Vec::new();
    let remaining_budget = MAX_STATS_INDEX_BYTES.saturating_sub(header.file_len);
    if remaining_budget >= STATS_JOURNAL_HEADER_LEN as u64
        && let Ok(BoundedFile::Bytes(jbytes)) =
            read_bounded(&journal_path_for(base_path), remaining_budget)
    {
        replay_journal_into(&jbytes, header.base_meta(), |id, stats, conflict| {
            let incoming = TreeStatsRecord { stats, conflict };
            match journal_map.get_mut(&id) {
                Some(existing) => {
                    *existing = merge_stats_records(*existing, incoming);
                }
                None => {
                    journal_order.push(id.clone());
                    journal_map.insert(id, incoming);
                }
            }
        });
    }

    Some(OpenLocalStats {
        base: OpenBase::V4 { file, header },
        journal_map,
        journal_order,
        probed_keys: HashSet::new(),
        disk_lookups: 0,
    })
}

impl TreeCache<'_> {
    /// Probes the lazily attached `.ord/tree-stats.cache` (+ `.journal`) for
    /// `id` on an in-memory miss, hydrating the full base snapshot once
    /// cumulative disk point lookups exceed [`LOCAL_STATS_HYDRATION_THRESHOLD`].
    pub(super) fn probe_local_stats(&mut self, id: &ObjectId) {
        let Some(mut store) = self.local_stats.take() else {
            return;
        };
        match &mut store.state {
            LocalStatsState::Exhausted => {
                self.local_stats = Some(store);
                return;
            }
            LocalStatsState::Unopened => {
                if let Some(open) = open_local_stats(&store.base_path) {
                    store.state = LocalStatsState::Open(Box::new(open));
                } else {
                    store.state = LocalStatsState::Exhausted;
                    self.local_stats = Some(store);
                    return;
                }
            }
            LocalStatsState::Open(_) => {}
        }

        let LocalStatsState::Open(open) = &mut store.state else {
            self.local_stats = Some(store);
            return;
        };

        if open.probed_keys.contains(id) {
            self.local_stats = Some(store);
            return;
        }

        // Check the replayed journal overlay first. When the journal entry has
        // both exact max_depth and a known conflict state, no base record can
        // refine it, so we avoid any base-file I/O.
        let journal_rec = open.journal_map.get(id).copied();
        if let Some(j_rec) = journal_rec
            && j_rec.conflict != ConflictState::Unknown
            && j_rec.stats.max_depth_exact
        {
            open.probed_keys.insert(id.clone());
            self.seed_streamed_record(id.clone(), j_rec.stats, j_rec.conflict);
            self.local_stats = Some(store);
            return;
        }

        open.disk_lookups = open.disk_lookups.saturating_add(1);
        if open.disk_lookups > LOCAL_STATS_HYDRATION_THRESHOLD {
            let base_path = store.base_path.clone();
            let prev_state = std::mem::replace(&mut store.state, LocalStatsState::Exhausted);
            if let LocalStatsState::Open(open_box) = prev_state {
                self.hydrate_from_open(&base_path, *open_box);
            }
            self.local_stats = Some(store);
            return;
        }

        open.probed_keys.insert(id.clone());
        let base_rec = match &mut open.base {
            OpenBase::V4 { file, header } => lookup_v4_record(file, *header, id),
            OpenBase::LegacyV3 => None,
        };
        let resolved = match (base_rec, journal_rec) {
            (Some(b), Some(j)) => Some(merge_stats_records(b, j)),
            (Some(b), None) => Some(b),
            (None, Some(j)) => Some(j),
            (None, None) => None,
        };
        if let Some(rec) = resolved {
            self.seed_streamed_record(id.clone(), rec.stats, rec.conflict);
        }
        self.local_stats = Some(store);
    }

    fn hydrate_from_open(&mut self, base_path: &Path, open: OpenLocalStats) {
        match open.base {
            OpenBase::V4 {
                mut file, header, ..
            } => {
                let Ok(len) = usize::try_from(header.file_len) else {
                    return;
                };
                if file.seek(SeekFrom::Start(0)).is_err() {
                    return;
                }
                let mut bytes = vec![0u8; len];
                if file.read_exact(&mut bytes).is_err() {
                    return;
                }
                let Some(decoded) = parse_v4_bytes(&bytes) else {
                    return;
                };
                self.stats.reserve(decoded.entries.len());
                let mut reserved_conflicts = false;
                let total = decoded.entries.len();
                for (seen, (id, rec)) in decoded.entries.into_iter().enumerate() {
                    if !matches!(rec.conflict, ConflictState::Unknown) && !reserved_conflicts {
                        self.conflict_summaries.reserve(total.saturating_sub(seen));
                        reserved_conflicts = true;
                    }
                    self.seed_streamed_record(id, rec.stats, rec.conflict);
                }
                for id in open.journal_order {
                    if let Some(&rec) = open.journal_map.get(&id) {
                        self.seed_streamed_record(id, rec.stats, rec.conflict);
                    }
                }
            }
            OpenBase::LegacyV3 => {
                let Ok(BoundedFile::Bytes(bytes)) = read_bounded(base_path, MAX_STATS_INDEX_BYTES)
                else {
                    return;
                };
                let Some((base_meta, count, payload)) = parse_v3_base_bytes(&bytes) else {
                    return;
                };
                let next_stats = self.stats.clone_or_with_capacity(count);
                let next_conflicts = self.conflict_summaries.clone_or_with_capacity(0);
                let prev_stats = std::mem::replace(&mut self.stats, next_stats);
                let prev_conflicts =
                    std::mem::replace(&mut self.conflict_summaries, next_conflicts);
                let mut reserved_conflicts = false;
                let mut seen = 0usize;
                if decode_records_payload(payload, |id, stats, conflict| {
                    if !matches!(conflict, ConflictState::Unknown) && !reserved_conflicts {
                        self.conflict_summaries.reserve(count.saturating_sub(seen));
                        reserved_conflicts = true;
                    }
                    seen = seen.saturating_add(1);
                    self.seed_streamed_record(id, stats, conflict);
                })
                .is_none()
                {
                    self.stats = prev_stats;
                    self.conflict_summaries = prev_conflicts;
                    return;
                }
                let remaining_budget = MAX_STATS_INDEX_BYTES.saturating_sub(base_meta.len);
                if remaining_budget >= STATS_JOURNAL_HEADER_LEN as u64
                    && let Ok(BoundedFile::Bytes(jbytes)) =
                        read_bounded(&journal_path_for(base_path), remaining_budget)
                {
                    replay_journal_into(&jbytes, base_meta, |id, stats, conflict| {
                        self.seed_streamed_record(id, stats, conflict);
                    });
                }
            }
        }
    }
}
