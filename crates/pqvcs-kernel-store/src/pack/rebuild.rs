//! Read-only pack index inspection and validated, deterministic `.idx` rebuild.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::base_cache::{DeltaBaseCache, DEFAULT_DELTA_CACHE_BYTES};
use super::delta;
use super::frame::{read_at, read_exact_at};
use super::writer::publish_index_file;
use super::{
    byte_to_alg, list_index_files, list_orphaned_packs, load_index, read_u32_be, read_u64_be,
    IndexEntry, PackSummary, PackVersion, COMP_LZ4, COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW,
    COMP_OFS_DELTA_ZSTD, COMP_RAW, COMP_ZSTD, ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN,
    MAX_DELTA_CHAIN_DEPTH, OFS_DELTA_HEADER_LEN, OFS_DELTA_LZ4_HEADER_LEN, PACK_MAGIC_V1,
    PACK_MAGIC_V2, PACK_MAGIC_V3, TRAILER_LEN,
};
use crate::zstd_codec;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::log::combine_prefix_crc;
use pqvcs_kernel::regular_file;
use pqvcs_kernel::store::MAX_OBJECT_LEN;

mod hash_batch;
use hash_batch::{rebuild_worker_count, record_hashed_entry, HashBatch, PendingHashEntry};

/// Classification of a pack index health issue under `<root>/objects/packs/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackIndexIssueKind {
    /// An existing `.idx` file failed header, length, or CRC32C validation.
    CorruptIndex {
        /// Validation error reason from loading the `.idx` file.
        reason: String,
    },
    /// A `.pack` file has no sibling `.idx` file.
    MissingIndex,
}

/// A corrupt or missing pack index discovered during read-only inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackIndexIssue {
    /// Path to the `.pack` file.
    pub pack_path: PathBuf,
    /// Path to the paired `.idx` file (corrupt or missing).
    pub idx_path: PathBuf,
    /// Whether the `.idx` file is corrupt or missing.
    pub kind: PackIndexIssueKind,
}

/// Sequential [`Read`] adapter backed by explicit positional reads (`read_at`).
///
/// Unlike `BufReader::new(file.try_clone()?)`, this never relies on the OS
/// kernel file cursor, which is shared across duplicated handles and mutated by
/// `FileExt::seek_read` on Windows whenever `reconstruct_base_at` reads an
/// ancestor frame.
struct PositionalReader<'a> {
    file: &'a File,
    pos: u64,
}

impl<'a> PositionalReader<'a> {
    fn new(file: &'a File) -> Self {
        Self { file, pos: 0 }
    }
}

impl Read for PositionalReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = read_at(self.file, buf, self.pos)?;
        let n_u64 = u64::try_from(n).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "positional read length overflow",
            )
        })?;
        self.pos = self.pos.checked_add(n_u64).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "positional read offset overflow",
            )
        })?;
        Ok(n)
    }
}

fn pack_file_err(pack_path: &Path, reason: impl Into<String>) -> KernelError {
    KernelError::PackFile {
        path: pack_path.to_path_buf(),
        reason: reason.into(),
    }
}

/// Strictly read-only inspection of all `.idx` and `.pack` files under `packs_dir`.
///
/// Validates every existing `.idx` file (header, size, and CRC32C trailer) and
/// detects orphaned `.pack` files missing their sibling `.idx` file. Never
/// creates, modifies, or deletes any files.
pub fn inspect_pack_indexes(packs_dir: &Path) -> Result<Vec<PackIndexIssue>, KernelError> {
    let mut issues = Vec::new();

    for idx_path in list_index_files(packs_dir)? {
        match load_index(&idx_path) {
            Ok(_) => {}
            Err(KernelError::PackIndex { reason, .. }) => {
                issues.push(PackIndexIssue {
                    pack_path: idx_path.with_extension("pack"),
                    idx_path,
                    kind: PackIndexIssueKind::CorruptIndex { reason },
                });
            }
            Err(err) => return Err(err),
        }
    }

    for (pack_path, _len) in list_orphaned_packs(packs_dir)? {
        let idx_path = pack_path.with_extension("idx");
        issues.push(PackIndexIssue {
            pack_path,
            idx_path,
            kind: PackIndexIssueKind::MissingIndex,
        });
    }

    issues.sort_by(|a, b| a.idx_path.cmp(&b.idx_path));
    Ok(issues)
}

/// Validates an entire `.pack` file (`ORDPACK\x01`, `ORDPACK\x02`, or `ORDPACK\x03`)
/// and atomically publishes a deterministic, sorted `.idx` file beside it.
///
/// Verifies the header, every sequential entry frame and per-entry CRC32C,
/// bounded intra-pack delta chains, reconstructed object digests, exact
/// trailing boundary, and full `.pack` CRC32C trailer before writing any `.idx`
/// file. If validation fails, returns [`KernelError::PackFile`] and leaves
/// `.ord/objects/packs/` untouched.
pub fn rebuild_pack_index(pack_path: &Path) -> Result<PackSummary, KernelError> {
    let (summary, _base_cache) = rebuild_pack_index_inner(pack_path, None)?;
    Ok(summary)
}

fn rebuild_pack_index_inner(
    pack_path: &Path,
    worker_override: Option<usize>,
) -> Result<(PackSummary, DeltaBaseCache), KernelError> {
    let (file, meta) = regular_file::open_with_metadata(pack_path, false).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            pack_file_err(pack_path, "paired pack file is missing")
        } else {
            pack_file_err(pack_path, format!("failed to open pack file: {e}"))
        }
    })?;
    let pack_bytes = meta.len();
    let header_len_u64 = u64::try_from(HEADER_LEN).unwrap_or(16);
    let trailer_len_u64 = u64::try_from(TRAILER_LEN).unwrap_or(4);
    let min_len = header_len_u64.saturating_add(trailer_len_u64);
    if pack_bytes < min_len {
        return Err(pack_file_err(pack_path, "pack file truncated"));
    }
    let body_end = pack_bytes
        .checked_sub(trailer_len_u64)
        .ok_or_else(|| pack_file_err(pack_path, "pack file trailer underflow"))?;

    let mut reader = BufReader::new(PositionalReader::new(&file));
    let mut header = [0u8; HEADER_LEN];
    reader
        .read_exact(&mut header)
        .map_err(|_| pack_file_err(pack_path, "pack header truncated"))?;

    let version = match header.get(..8) {
        Some(m) if m == PACK_MAGIC_V1.as_slice() => PackVersion::V1,
        Some(m) if m == PACK_MAGIC_V2.as_slice() => PackVersion::V2,
        Some(m) if m == PACK_MAGIC_V3.as_slice() => PackVersion::V3,
        _ => return Err(pack_file_err(pack_path, "invalid pack magic")),
    };
    let alg = header
        .get(8)
        .copied()
        .and_then(byte_to_alg)
        .ok_or_else(|| pack_file_err(pack_path, "unknown pack algorithm"))?;
    if header.get(9..12) != Some(&[0u8, 0, 0][..]) {
        return Err(pack_file_err(
            pack_path,
            "non-zero reserved bytes in pack header",
        ));
    }
    let object_count_u32 = header
        .get(12..16)
        .and_then(read_u32_be)
        .ok_or_else(|| pack_file_err(pack_path, "truncated pack object count"))?;
    if object_count_u32 == 0 {
        return Err(pack_file_err(pack_path, "pack file declares zero objects"));
    }
    let object_count = usize::try_from(object_count_u32)
        .map_err(|_| pack_file_err(pack_path, "pack object count overflow"))?;
    let max_output_len = usize::try_from(MAX_OBJECT_LEN)
        .map_err(|_| pack_file_err(pack_path, "max object length overflow"))?;

    let mut pack_crc = pqvcs_kernel::crc32c(&header);
    let mut offset = header_len_u64;
    let mut index_entries: Vec<IndexEntry> = Vec::with_capacity(object_count);
    let mut seen_digests: HashSet<Vec<u8>> = HashSet::with_capacity(object_count);
    let mut valid_offsets: HashMap<u64, usize> = HashMap::with_capacity(object_count);
    let base_cache = DeltaBaseCache::new(DEFAULT_DELTA_CACHE_BYTES);
    let mut payload: Vec<u8> = Vec::new();
    let workers = worker_override
        .map(|w| w.max(1))
        .unwrap_or_else(|| rebuild_worker_count(object_count));
    let mut hash_batch = HashBatch::new(alg, workers);
    let mut uncompressed_bytes: u64 = 0;

    let entry_hdr_len_u64 = u64::try_from(ENTRY_HEADER_LEN).unwrap_or(9);
    let entry_crc_len_u64 = u64::try_from(ENTRY_CRC_LEN).unwrap_or(4);

    for _ in 0..object_count {
        let entry_offset = offset;
        let min_entry_end = entry_offset
            .checked_add(entry_hdr_len_u64)
            .and_then(|n| n.checked_add(entry_crc_len_u64))
            .ok_or_else(|| pack_file_err(pack_path, "pack entry offset overflow"))?;
        if min_entry_end > body_end {
            return Err(pack_file_err(
                pack_path,
                format!("pack entry truncated at offset {entry_offset}"),
            ));
        }

        let mut entry_hdr = [0u8; ENTRY_HEADER_LEN];
        reader
            .read_exact(&mut entry_hdr)
            .map_err(|_| pack_file_err(pack_path, "pack entry header truncated"))?;
        let comp = *entry_hdr
            .first()
            .ok_or_else(|| pack_file_err(pack_path, "missing entry compression byte"))?;
        let uncompressed_len = entry_hdr
            .get(1..5)
            .and_then(read_u32_be)
            .ok_or_else(|| pack_file_err(pack_path, "truncated entry uncompressed length"))?;
        let stored_len = entry_hdr
            .get(5..9)
            .and_then(read_u32_be)
            .ok_or_else(|| pack_file_err(pack_path, "truncated entry stored length"))?;
        if u64::from(uncompressed_len) > MAX_OBJECT_LEN || u64::from(stored_len) > MAX_OBJECT_LEN {
            return Err(pack_file_err(
                pack_path,
                format!("pack entry exceeds maximum object size at offset {entry_offset}"),
            ));
        }

        let stored_usize = usize::try_from(stored_len)
            .map_err(|_| pack_file_err(pack_path, "entry stored length overflow"))?;
        let uncompressed_usize = usize::try_from(uncompressed_len)
            .map_err(|_| pack_file_err(pack_path, "entry uncompressed length overflow"))?;
        let next_offset = entry_offset
            .checked_add(entry_hdr_len_u64)
            .and_then(|n| n.checked_add(u64::from(stored_len)))
            .and_then(|n| n.checked_add(entry_crc_len_u64))
            .ok_or_else(|| pack_file_err(pack_path, "pack entry length overflow"))?;
        if next_offset > body_end {
            return Err(pack_file_err(
                pack_path,
                format!("pack entry payload truncated at offset {entry_offset}"),
            ));
        }

        if payload.capacity() < stored_usize {
            payload.clear();
            payload
                .try_reserve(stored_usize)
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        }
        payload.resize(stored_usize, 0);
        reader
            .read_exact(&mut payload)
            .map_err(|_| pack_file_err(pack_path, "pack entry payload truncated"))?;

        let mut entry_crc_bytes = [0u8; ENTRY_CRC_LEN];
        reader
            .read_exact(&mut entry_crc_bytes)
            .map_err(|_| pack_file_err(pack_path, "pack entry CRC truncated"))?;
        let expected_entry_crc = u32::from_be_bytes(entry_crc_bytes);
        let computed_entry_crc =
            pqvcs_kernel::crc32c_append(pqvcs_kernel::crc32c(&entry_hdr), &payload);
        if computed_entry_crc != expected_entry_crc {
            return Err(pack_file_err(
                pack_path,
                format!("pack entry CRC32C mismatch at offset {entry_offset}"),
            ));
        }

        let entry_body_len = ENTRY_HEADER_LEN
            .checked_add(stored_usize)
            .ok_or_else(|| pack_file_err(pack_path, "pack entry length overflow"))?;
        pack_crc = combine_prefix_crc(pack_crc, computed_entry_crc, entry_body_len);
        pack_crc = pqvcs_kernel::crc32c_append(pack_crc, &entry_crc_bytes);

        let (raw, depth) = decode_sequential_entry(
            pack_path,
            &file,
            version,
            entry_offset,
            comp,
            &payload,
            uncompressed_usize,
            max_output_len,
            &valid_offsets,
            &base_cache,
        )?;

        valid_offsets.insert(entry_offset, depth);
        if workers > 1 {
            hash_batch.push(
                PendingHashEntry {
                    raw: raw.into_owned(),
                    offset: entry_offset,
                    stored_len,
                    uncompressed_len,
                },
                pack_path,
                &mut seen_digests,
                &mut index_entries,
            )?;
        } else {
            let digest = ObjectId::of_encoded(alg, &raw).digest().to_vec();
            record_hashed_entry(
                pack_path,
                entry_offset,
                stored_len,
                uncompressed_len,
                digest,
                &mut seen_digests,
                &mut index_entries,
            )?;
        }
        uncompressed_bytes = uncompressed_bytes.saturating_add(u64::from(uncompressed_len));
        offset = next_offset;
    }

    hash_batch.flush(pack_path, &mut seen_digests, &mut index_entries)?;

    if offset != body_end {
        return Err(pack_file_err(
            pack_path,
            "pack file has trailing bytes before CRC32C trailer",
        ));
    }

    let mut trailer_bytes = [0u8; TRAILER_LEN];
    reader
        .read_exact(&mut trailer_bytes)
        .map_err(|_| pack_file_err(pack_path, "pack CRC32C trailer truncated"))?;
    let expected_pack_crc = u32::from_be_bytes(trailer_bytes);
    if pack_crc != expected_pack_crc {
        return Err(pack_file_err(pack_path, "pack CRC32C trailer mismatch"));
    }

    index_entries.sort_by(|a, b| a.digest.cmp(&b.digest));
    let idx_path = pack_path.with_extension("idx");
    let idx_bytes = publish_index_file(&idx_path, alg, &index_entries)?;

    Ok((
        PackSummary {
            pack_path: pack_path.to_path_buf(),
            idx_path,
            object_count: u64::from(object_count_u32),
            uncompressed_bytes,
            pack_bytes,
            idx_bytes,
        },
        base_cache,
    ))
}

#[allow(clippy::too_many_arguments)]
fn decode_sequential_entry<'a>(
    pack_path: &Path,
    file: &File,
    version: PackVersion,
    entry_offset: u64,
    comp: u8,
    payload: &'a [u8],
    uncompressed_usize: usize,
    max_output_len: usize,
    valid_offsets: &HashMap<u64, usize>,
    base_cache: &DeltaBaseCache,
) -> Result<(Cow<'a, [u8]>, usize), KernelError> {
    match comp {
        COMP_RAW => {
            if payload.len() != uncompressed_usize {
                return Err(pack_file_err(
                    pack_path,
                    format!("raw entry length mismatch at offset {entry_offset}"),
                ));
            }
            Ok((Cow::Borrowed(payload), 0))
        }
        COMP_LZ4 => {
            let decompressed =
                lz4_flex::block::decompress(payload, uncompressed_usize).map_err(|_| {
                    pack_file_err(
                        pack_path,
                        format!("LZ4 decompression failed at offset {entry_offset}"),
                    )
                })?;
            if decompressed.len() != uncompressed_usize {
                return Err(pack_file_err(
                    pack_path,
                    format!("decompressed length mismatch at offset {entry_offset}"),
                ));
            }
            Ok((Cow::Owned(decompressed), 0))
        }
        COMP_ZSTD => {
            if version != PackVersion::V3 {
                return Err(pack_file_err(
                    pack_path,
                    format!("Zstd entry found in non-v3 pack at offset {entry_offset}"),
                ));
            }
            let decompressed = zstd_codec::decompress_exact_io(payload, uncompressed_usize)
                .map_err(|_| {
                    pack_file_err(
                        pack_path,
                        format!("Zstd decompression failed at offset {entry_offset}"),
                    )
                })?;
            Ok((Cow::Owned(decompressed), 0))
        }
        COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_LZ4 | COMP_OFS_DELTA_ZSTD => {
            let allowed = match comp {
                COMP_OFS_DELTA_ZSTD => version == PackVersion::V3,
                _ => matches!(version, PackVersion::V2 | PackVersion::V3),
            };
            if !allowed {
                return Err(pack_file_err(
                    pack_path,
                    format!("delta entry mode {comp} disallowed at offset {entry_offset}"),
                ));
            }
            let (base_offset, delta_bytes) =
                decode_delta_payload(pack_path, entry_offset, comp, payload)?;
            let Some(&base_depth) = valid_offsets.get(&base_offset) else {
                return Err(pack_file_err(
                    pack_path,
                    format!("delta base offset {base_offset} is invalid at offset {entry_offset}"),
                ));
            };
            let depth = base_depth.saturating_add(1);
            if depth > MAX_DELTA_CHAIN_DEPTH {
                return Err(pack_file_err(
                    pack_path,
                    format!("delta chain depth exceeds maximum at offset {entry_offset}"),
                ));
            }
            let base_arc = reconstruct_base_at(
                pack_path,
                file,
                version,
                base_offset,
                max_output_len,
                base_cache,
            )?;
            let reconstructed = delta::apply_delta(&base_arc, &delta_bytes, max_output_len)
                .map_err(|_| {
                    pack_file_err(
                        pack_path,
                        format!("delta application failed at offset {entry_offset}"),
                    )
                })?;
            if reconstructed.len() != uncompressed_usize {
                return Err(pack_file_err(
                    pack_path,
                    format!("reconstructed delta length mismatch at offset {entry_offset}"),
                ));
            }
            Ok((Cow::Owned(reconstructed), depth))
        }
        _ => Err(pack_file_err(
            pack_path,
            format!("unknown compression mode {comp} at offset {entry_offset}"),
        )),
    }
}

fn decode_delta_payload(
    pack_path: &Path,
    entry_offset: u64,
    comp: u8,
    payload: &[u8],
) -> Result<(u64, Vec<u8>), KernelError> {
    let rel_offset = payload
        .get(..OFS_DELTA_HEADER_LEN)
        .and_then(read_u64_be)
        .ok_or_else(|| {
            pack_file_err(
                pack_path,
                format!("truncated delta header at offset {entry_offset}"),
            )
        })?;
    let header_len_u64 = u64::try_from(HEADER_LEN).unwrap_or(16);
    if rel_offset == 0 {
        return Err(pack_file_err(
            pack_path,
            format!("zero relative delta offset at offset {entry_offset}"),
        ));
    }
    let base_offset = entry_offset.checked_sub(rel_offset).ok_or_else(|| {
        pack_file_err(
            pack_path,
            format!("delta base offset underflow at offset {entry_offset}"),
        )
    })?;
    if base_offset < header_len_u64 {
        return Err(pack_file_err(
            pack_path,
            format!("delta base offset points into header at offset {entry_offset}"),
        ));
    }

    let delta_bytes = if comp == COMP_OFS_DELTA_RAW {
        payload
            .get(OFS_DELTA_HEADER_LEN..)
            .ok_or_else(|| {
                pack_file_err(
                    pack_path,
                    format!("truncated raw delta payload at offset {entry_offset}"),
                )
            })?
            .to_vec()
    } else {
        let raw_delta_len_u32 = payload
            .get(OFS_DELTA_HEADER_LEN..OFS_DELTA_LZ4_HEADER_LEN)
            .and_then(read_u32_be)
            .ok_or_else(|| {
                pack_file_err(
                    pack_path,
                    format!("truncated LZ4 delta header at offset {entry_offset}"),
                )
            })?;
        if u64::from(raw_delta_len_u32) > MAX_OBJECT_LEN {
            return Err(pack_file_err(
                pack_path,
                format!("delta payload exceeds maximum size at offset {entry_offset}"),
            ));
        }
        let raw_delta_len = usize::try_from(raw_delta_len_u32)
            .map_err(|_| pack_file_err(pack_path, "delta length overflow"))?;
        let compressed_delta = payload.get(OFS_DELTA_LZ4_HEADER_LEN..).ok_or_else(|| {
            pack_file_err(
                pack_path,
                format!("truncated LZ4 delta payload at offset {entry_offset}"),
            )
        })?;
        if comp == COMP_OFS_DELTA_ZSTD {
            zstd_codec::decompress_exact_io(compressed_delta, raw_delta_len).map_err(|_| {
                pack_file_err(
                    pack_path,
                    format!("Zstd delta decompression failed at offset {entry_offset}"),
                )
            })?
        } else {
            let out =
                lz4_flex::block::decompress(compressed_delta, raw_delta_len).map_err(|_| {
                    pack_file_err(
                        pack_path,
                        format!("LZ4 delta decompression failed at offset {entry_offset}"),
                    )
                })?;
            if out.len() != raw_delta_len {
                return Err(pack_file_err(
                    pack_path,
                    format!("LZ4 delta length mismatch at offset {entry_offset}"),
                ));
            }
            out
        }
    };
    Ok((base_offset, delta_bytes))
}

/// Reconstructs an already-validated ancestor entry at `start_offset` if it was
/// evicted from `base_cache`.
fn reconstruct_base_at(
    pack_path: &Path,
    file: &File,
    version: PackVersion,
    start_offset: u64,
    max_output_len: usize,
    base_cache: &DeltaBaseCache,
) -> Result<Arc<Vec<u8>>, KernelError> {
    if let Some(cached) = base_cache.get(0, start_offset) {
        return Ok(cached);
    }

    struct Pending {
        entry_offset: u64,
        expected_len: usize,
        delta_bytes: Vec<u8>,
    }

    let mut chain: Vec<Pending> = Vec::new();
    let mut cur_offset = start_offset;
    let entry_hdr_len_u64 = u64::try_from(ENTRY_HEADER_LEN).unwrap_or(9);

    let mut current_arc: Arc<Vec<u8>> = loop {
        if let Some(cached) = base_cache.get(0, cur_offset) {
            break cached;
        }
        let mut entry_hdr = [0u8; ENTRY_HEADER_LEN];
        read_exact_at(file, &mut entry_hdr, cur_offset).map_err(|_| {
            pack_file_err(
                pack_path,
                format!("failed to read ancestor entry header at offset {cur_offset}"),
            )
        })?;
        let comp = *entry_hdr
            .first()
            .ok_or_else(|| pack_file_err(pack_path, "missing ancestor compression byte"))?;
        let uncompressed_len = entry_hdr
            .get(1..5)
            .and_then(read_u32_be)
            .ok_or_else(|| pack_file_err(pack_path, "truncated ancestor uncompressed length"))?;
        let stored_len = entry_hdr
            .get(5..9)
            .and_then(read_u32_be)
            .ok_or_else(|| pack_file_err(pack_path, "truncated ancestor stored length"))?;
        let stored_usize = usize::try_from(stored_len)
            .map_err(|_| pack_file_err(pack_path, "ancestor stored length overflow"))?;
        let uncompressed_usize = usize::try_from(uncompressed_len)
            .map_err(|_| pack_file_err(pack_path, "ancestor uncompressed length overflow"))?;
        let payload_offset = cur_offset
            .checked_add(entry_hdr_len_u64)
            .ok_or_else(|| pack_file_err(pack_path, "ancestor payload offset overflow"))?;
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(stored_usize)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        payload.resize(stored_usize, 0);
        read_exact_at(file, &mut payload, payload_offset).map_err(|_| {
            pack_file_err(
                pack_path,
                format!("failed to read ancestor payload at offset {cur_offset}"),
            )
        })?;

        match comp {
            COMP_RAW => {
                let arc = Arc::new(payload);
                base_cache.insert(0, cur_offset, Arc::clone(&arc));
                break arc;
            }
            COMP_LZ4 => {
                let decompressed = lz4_flex::block::decompress(&payload, uncompressed_usize)
                    .map_err(|_| {
                        pack_file_err(
                            pack_path,
                            format!("ancestor LZ4 decompression failed at offset {cur_offset}"),
                        )
                    })?;
                let arc = Arc::new(decompressed);
                base_cache.insert(0, cur_offset, Arc::clone(&arc));
                break arc;
            }
            COMP_ZSTD if version == PackVersion::V3 => {
                let decompressed = zstd_codec::decompress_exact_io(&payload, uncompressed_usize)
                    .map_err(|_| {
                        pack_file_err(
                            pack_path,
                            format!("ancestor Zstd decompression failed at offset {cur_offset}"),
                        )
                    })?;
                let arc = Arc::new(decompressed);
                base_cache.insert(0, cur_offset, Arc::clone(&arc));
                break arc;
            }
            COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_LZ4
                if matches!(version, PackVersion::V2 | PackVersion::V3) =>
            {
                if chain.len() >= MAX_DELTA_CHAIN_DEPTH {
                    return Err(pack_file_err(
                        pack_path,
                        format!("ancestor delta chain exceeds maximum at offset {cur_offset}"),
                    ));
                }
                let (base_offset, delta_bytes) =
                    decode_delta_payload(pack_path, cur_offset, comp, &payload)?;
                chain.push(Pending {
                    entry_offset: cur_offset,
                    expected_len: uncompressed_usize,
                    delta_bytes,
                });
                cur_offset = base_offset;
            }
            COMP_OFS_DELTA_ZSTD if version == PackVersion::V3 => {
                if chain.len() >= MAX_DELTA_CHAIN_DEPTH {
                    return Err(pack_file_err(
                        pack_path,
                        format!("ancestor delta chain exceeds maximum at offset {cur_offset}"),
                    ));
                }
                let (base_offset, delta_bytes) =
                    decode_delta_payload(pack_path, cur_offset, comp, &payload)?;
                chain.push(Pending {
                    entry_offset: cur_offset,
                    expected_len: uncompressed_usize,
                    delta_bytes,
                });
                cur_offset = base_offset;
            }
            _ => {
                return Err(pack_file_err(
                    pack_path,
                    format!("invalid ancestor compression mode at offset {cur_offset}"),
                ));
            }
        }
    };

    while let Some(step) = chain.pop() {
        let reconstructed = delta::apply_delta(&current_arc, &step.delta_bytes, max_output_len)
            .map_err(|_| {
                pack_file_err(
                    pack_path,
                    format!(
                        "ancestor delta reconstruction failed at offset {}",
                        step.entry_offset
                    ),
                )
            })?;
        if reconstructed.len() != step.expected_len {
            return Err(pack_file_err(
                pack_path,
                format!(
                    "ancestor delta length mismatch at offset {}",
                    step.entry_offset
                ),
            ));
        }
        let next_arc = Arc::new(reconstructed);
        base_cache.insert(0, step.entry_offset, Arc::clone(&next_arc));
        current_arc = next_arc;
    }

    Ok(current_arc)
}

#[cfg(test)]
mod tests;
