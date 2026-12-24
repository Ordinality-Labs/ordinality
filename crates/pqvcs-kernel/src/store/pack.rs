//! Draft compressed packfile and sorted index format (`.pack` / `.idx`).
//!
//! Files live under `<root>/objects/packs/` as pairs:
//! - `pack-<32-hex>.pack` — header, sequential compressed object entries, CRC32C trailer.
//! - `pack-<32-hex>.idx`  — header, lexicographically sorted object index, CRC32C trailer.
//!
//! This format is a draft in the early developer preview and is not frozen.
//!
//! Publication is two-phase and atomic:
//! 1. Write `.pack` to a temp file, `sync_data`, rename to `pack-<id>.pack`, `sync_dir`.
//! 2. Write `.idx` to a temp file, `sync_data`, rename to `pack-<id>.idx`, `sync_dir`.
//!
//! Readers discover published packs solely through `*.idx` files. A crash before
//! step 2 completes leaves an orphaned `.pack` (or `.tmp-*`) ignored by readers
//! while all loose objects remain intact.

use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use super::fs::{create_dirs_durably, create_temp, sync_dir, MAX_OBJECT_LEN};
use super::verified;
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::log::combine_prefix_crc;
use crate::regular_file;

const PACK_MAGIC: &[u8; 8] = b"ORDPACK\x01";
const IDX_MAGIC: &[u8; 8] = b"ORDPIDX\x01";

const HEADER_LEN: usize = 16;
const TRAILER_LEN: usize = 4;
const ENTRY_HEADER_LEN: usize = 9; // comp (1) + uncompressed_len (4) + stored_len (4)
const ENTRY_CRC_LEN: usize = 4;
const IDX_RECORD_META_LEN: usize = 16; // offset (8) + stored_len (4) + uncompressed_len (4)

const COMP_RAW: u8 = 0;
const COMP_LZ4: u8 = 1;

/// Maximum index file size accepted on read (256 MiB).
const MAX_IDX_LEN: u64 = 256 << 20;

/// Buffer capacity for sequential `.pack` writes (64 KiB).
const PACK_WRITE_BUF_CAPACITY: usize = 65_536;

/// Summary returned after publishing a new packfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackSummary {
    /// Path of the published `.pack` file.
    pub pack_path: PathBuf,
    /// Path of the published `.idx` file.
    pub idx_path: PathBuf,
    /// Number of objects written into the packfile.
    pub object_count: u64,
    /// Total uncompressed bytes of all packed objects.
    pub uncompressed_bytes: u64,
    /// Final `.pack` file size in bytes.
    pub pack_bytes: u64,
    /// Final `.idx` file size in bytes.
    pub idx_bytes: u64,
}

#[derive(Debug, Clone)]
struct IndexEntry {
    digest: Vec<u8>,
    offset: u64,
    stored_len: u32,
    uncompressed_len: u32,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct LookupHit {
    offset: u64,
    stored_len: u32,
    uncompressed_len: u32,
}

/// A verified `.idx` table retained in memory for repeated binary search.
#[derive(Debug)]
pub(super) struct LoadedPackIndex {
    idx_path: PathBuf,
    pack_path: PathBuf,
    alg: HashAlgorithm,
    digest_len: usize,
    count: usize,
    record_len: usize,
    table: Vec<u8>,
}

impl LoadedPackIndex {
    pub(super) fn idx_path(&self) -> &Path {
        &self.idx_path
    }

    pub(super) fn pack_path(&self) -> &Path {
        &self.pack_path
    }

    pub(super) fn lookup(&self, id: &ObjectId) -> io::Result<Option<LookupHit>> {
        if self.alg != id.alg() {
            return Ok(None);
        }

        let target = id.digest();
        let mut lo: usize = 0;
        let mut hi: usize = self.count;
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            let rec_start = mid
                .checked_mul(self.record_len)
                .ok_or_else(|| invalid_data("index offset overflow"))?;
            let digest_end = rec_start
                .checked_add(self.digest_len)
                .ok_or_else(|| invalid_data("index digest offset overflow"))?;
            let rec_digest = self
                .table
                .get(rec_start..digest_end)
                .ok_or_else(|| invalid_data("index record out of bounds"))?;
            match rec_digest.cmp(target) {
                Ordering::Less => {
                    lo = mid.saturating_add(1);
                }
                Ordering::Greater => {
                    hi = mid;
                }
                Ordering::Equal => {
                    let meta_end = digest_end
                        .checked_add(IDX_RECORD_META_LEN)
                        .ok_or_else(|| invalid_data("index meta overflow"))?;
                    let meta = self
                        .table
                        .get(digest_end..meta_end)
                        .ok_or_else(|| invalid_data("index meta out of bounds"))?;
                    let offset = meta
                        .get(0..8)
                        .and_then(read_u64_be)
                        .ok_or_else(|| invalid_data("index offset decode"))?;
                    let stored_len = meta
                        .get(8..12)
                        .and_then(read_u32_be)
                        .ok_or_else(|| invalid_data("index stored_len decode"))?;
                    let uncompressed_len = meta
                        .get(12..16)
                        .and_then(read_u32_be)
                        .ok_or_else(|| invalid_data("index uncompressed_len decode"))?;
                    return Ok(Some(LookupHit {
                        offset,
                        stored_len,
                        uncompressed_len,
                    }));
                }
            }
        }
        Ok(None)
    }
}

/// A `.pack` file handle whose header magic and algorithm were verified on open.
#[derive(Debug)]
pub(super) struct VerifiedPackFile {
    file: File,
    alg: HashAlgorithm,
}

fn alg_to_byte(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 1,
        HashAlgorithm::Sha512 => 2,
    }
}

fn byte_to_alg(b: u8) -> Option<HashAlgorithm> {
    match b {
        1 => Some(HashAlgorithm::Sha384),
        2 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn read_u32_be(bytes: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn read_u64_be(bytes: &[u8]) -> Option<u64> {
    let arr: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

/// Lists all published `.idx` files under `packs_dir` in deterministic name order.
/// Returns an empty list if `packs_dir` does not exist.
pub(crate) fn list_index_files(packs_dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(packs_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut idxs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("idx") && entry.file_type()?.is_file()
        {
            idxs.push(path);
        }
    }
    idxs.sort();
    Ok(idxs)
}

/// Lists orphaned `.pack` files under `packs_dir` that have no sibling `.idx` file.
pub(crate) fn list_orphaned_packs(packs_dir: &Path) -> io::Result<Vec<(PathBuf, u64)>> {
    let entries = match fs::read_dir(packs_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut orphans = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("pack") && entry.file_type()?.is_file()
        {
            let idx_path = path.with_extension("idx");
            if !idx_path.try_exists()? {
                let len = entry.metadata()?.len();
                orphans.push((path, len));
            }
        }
    }
    orphans.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(orphans)
}

/// Opens, validates, and CRC32C-verifies an `.idx` file, returning its in-memory
/// sorted digest table.
pub(super) fn load_index(idx_path: &Path) -> io::Result<LoadedPackIndex> {
    let (file, metadata) = regular_file::open_with_metadata(idx_path, false)?;
    let len = metadata.len();
    if len > MAX_IDX_LEN {
        return Err(invalid_data("pack index exceeds maximum size"));
    }
    let min_len = u64::try_from(HEADER_LEN.saturating_add(TRAILER_LEN))
        .map_err(|_| invalid_data("index size overflow"))?;
    if len < min_len {
        return Err(invalid_data("pack index truncated"));
    }
    let cap = usize::try_from(len).map_err(|_| invalid_data("pack index size overflow"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(cap)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    file.take(MAX_IDX_LEN.saturating_add(1))
        .read_to_end(&mut buf)?;

    if buf.len() < HEADER_LEN.saturating_add(TRAILER_LEN) {
        return Err(invalid_data("pack index truncated"));
    }
    if buf.get(..8) != Some(IDX_MAGIC.as_slice()) {
        return Err(invalid_data("invalid pack index magic"));
    }
    let alg_byte = *buf.get(8).ok_or_else(|| invalid_data("truncated index"))?;
    let idx_alg = byte_to_alg(alg_byte).ok_or_else(|| invalid_data("unknown pack algorithm"))?;
    let digest_len = usize::from(*buf.get(9).ok_or_else(|| invalid_data("truncated index"))?);
    if digest_len != idx_alg.len() {
        return Err(invalid_data("pack index digest length mismatch"));
    }
    let count_u32 = buf
        .get(12..16)
        .and_then(read_u32_be)
        .ok_or_else(|| invalid_data("truncated index count"))?;
    let count = usize::try_from(count_u32).map_err(|_| invalid_data("index count overflow"))?;
    let record_len = digest_len
        .checked_add(IDX_RECORD_META_LEN)
        .ok_or_else(|| invalid_data("index record size overflow"))?;
    let table_len = count
        .checked_mul(record_len)
        .ok_or_else(|| invalid_data("index table size overflow"))?;
    let expected_len = HEADER_LEN
        .checked_add(table_len)
        .and_then(|n| n.checked_add(TRAILER_LEN))
        .ok_or_else(|| invalid_data("index total size overflow"))?;
    if buf.len() != expected_len {
        return Err(invalid_data("pack index length mismatch"));
    }

    let body_end = expected_len
        .checked_sub(TRAILER_LEN)
        .ok_or_else(|| invalid_data("index trailer underflow"))?;
    let body = buf
        .get(..body_end)
        .ok_or_else(|| invalid_data("index body slice"))?;
    let expected_crc = buf
        .get(body_end..)
        .and_then(read_u32_be)
        .ok_or_else(|| invalid_data("index trailer slice"))?;
    if crc32c::crc32c(body) != expected_crc {
        return Err(invalid_data("pack index CRC32C mismatch"));
    }

    let table = buf
        .get(HEADER_LEN..body_end)
        .ok_or_else(|| invalid_data("index table slice"))?
        .to_vec();

    Ok(LoadedPackIndex {
        idx_path: idx_path.to_path_buf(),
        pack_path: idx_path.with_extension("pack"),
        alg: idx_alg,
        digest_len,
        count,
        record_len,
        table,
    })
}

/// Reads and validates an `.idx` file, then binary-searches it for `id`.
#[cfg(test)]
fn lookup_in_index(idx_path: &Path, id: &ObjectId) -> io::Result<Option<LookupHit>> {
    load_index(idx_path)?.lookup(id)
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                let n_u64 =
                    u64::try_from(n).map_err(|_| invalid_data("pack read length overflow"))?;
                offset = offset
                    .checked_add(n_u64)
                    .ok_or_else(|| invalid_data("pack read offset overflow"))?;
                buf = buf
                    .get_mut(n..)
                    .ok_or_else(|| invalid_data("pack read slice overflow"))?;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Opens a `.pack` file and validates its 16-byte header magic and hash algorithm once.
pub(super) fn open_verified_pack(
    pack_path: &Path,
    id: &ObjectId,
) -> Result<VerifiedPackFile, KernelError> {
    let file = regular_file::open(pack_path, false)?;
    let mut header = [0u8; HEADER_LEN];
    read_exact_at(&file, &mut header, 0).map_err(|_| KernelError::Integrity(id.clone()))?;
    if header.get(..8) != Some(PACK_MAGIC.as_slice()) {
        return Err(KernelError::Integrity(id.clone()));
    }
    let pack_alg = header
        .get(8)
        .copied()
        .and_then(byte_to_alg)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if pack_alg != id.alg() {
        return Err(KernelError::Integrity(id.clone()));
    }
    Ok(VerifiedPackFile {
        file,
        alg: pack_alg,
    })
}

/// Reads and decompresses a single object entry from an already-verified `.pack` file at `hit`.
pub(super) fn read_pack_entry_from_file(
    pack: &VerifiedPackFile,
    id: &ObjectId,
    hit: LookupHit,
) -> Result<Vec<u8>, KernelError> {
    if pack.alg != id.alg()
        || u64::from(hit.uncompressed_len) > MAX_OBJECT_LEN
        || u64::from(hit.stored_len) > MAX_OBJECT_LEN
    {
        return Err(KernelError::Integrity(id.clone()));
    }

    let stored_usize =
        usize::try_from(hit.stored_len).map_err(|_| KernelError::Integrity(id.clone()))?;
    let uncompressed_usize =
        usize::try_from(hit.uncompressed_len).map_err(|_| KernelError::Integrity(id.clone()))?;
    let frame_len = ENTRY_HEADER_LEN
        .checked_add(stored_usize)
        .and_then(|n| n.checked_add(ENTRY_CRC_LEN))
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;

    let mut frame = Vec::new();
    frame
        .try_reserve_exact(frame_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    frame.resize(frame_len, 0);
    read_exact_at(&pack.file, &mut frame, hit.offset)
        .map_err(|_| KernelError::Integrity(id.clone()))?;

    let crc_start = ENTRY_HEADER_LEN
        .checked_add(stored_usize)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_body = frame
        .get(..crc_start)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let expected_crc = frame
        .get(crc_start..)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if crc32c::crc32c(entry_body) != expected_crc {
        return Err(KernelError::Integrity(id.clone()));
    }

    let comp = *entry_body
        .first()
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_uncompressed = entry_body
        .get(1..5)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_stored = entry_body
        .get(5..9)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if entry_uncompressed != hit.uncompressed_len || entry_stored != hit.stored_len {
        return Err(KernelError::Integrity(id.clone()));
    }

    let payload = entry_body
        .get(ENTRY_HEADER_LEN..)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;

    let raw = match comp {
        COMP_RAW => {
            if payload.len() != uncompressed_usize {
                return Err(KernelError::Integrity(id.clone()));
            }
            payload.to_vec()
        }
        COMP_LZ4 => {
            let decompressed = lz4_flex::block::decompress(payload, uncompressed_usize)
                .map_err(|_| KernelError::Integrity(id.clone()))?;
            if decompressed.len() != uncompressed_usize {
                return Err(KernelError::Integrity(id.clone()));
            }
            decompressed
        }
        _ => return Err(KernelError::Integrity(id.clone())),
    };

    verified(id, raw)
}

/// Reads and decompresses a single object entry from a `.pack` file at `hit`.
#[cfg(test)]
fn read_pack_entry(
    pack_path: &Path,
    id: &ObjectId,
    hit: LookupHit,
) -> Result<Vec<u8>, KernelError> {
    let pack = open_verified_pack(pack_path, id)?;
    read_pack_entry_from_file(&pack, id, hit)
}

/// Looks up `id` across all published packs in `packs_dir`.
#[cfg(test)]
pub(crate) fn get_from_packs(
    packs_dir: &Path,
    id: &ObjectId,
) -> Result<Option<Vec<u8>>, KernelError> {
    for idx_path in list_index_files(packs_dir)? {
        if let Some(hit) = lookup_in_index(&idx_path, id)? {
            let pack_path = idx_path.with_extension("pack");
            let bytes = read_pack_entry(&pack_path, id, hit)?;
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

/// Returns whether `id` exists in any published pack index under `packs_dir`.
#[cfg(test)]
pub(crate) fn contains_in_packs(packs_dir: &Path, id: &ObjectId) -> Result<bool, KernelError> {
    for idx_path in list_index_files(packs_dir)? {
        if lookup_in_index(&idx_path, id)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
pub(crate) mod publish_hook {
    use std::cell::RefCell;
    use std::io;

    thread_local! {
        static FAIL_BEFORE_IDX: RefCell<bool> = const { RefCell::new(false) };
    }

    pub(crate) fn fail_before_idx() {
        FAIL_BEFORE_IDX.with(|f| *f.borrow_mut() = true);
    }

    pub(super) fn check_before_idx() -> io::Result<()> {
        FAIL_BEFORE_IDX.with(|f| {
            let mut flag = f.borrow_mut();
            if *flag {
                *flag = false;
                return Err(io::Error::other("simulated crash before index publication"));
            }
            Ok(())
        })
    }
}

struct EncodedPackEntry {
    entry_hdr: [u8; ENTRY_HEADER_LEN],
    compressed: Option<Vec<u8>>,
    entry_crc: u32,
    entry_crc_bytes: [u8; ENTRY_CRC_LEN],
    uncompressed_len: u32,
    stored_len: u32,
}

fn write_pack_chunk(
    writer: &mut impl Write,
    hash: &mut aws_lc_rs::digest::Context,
    off: &mut u64,
    chunk: &[u8],
) -> io::Result<()> {
    writer.write_all(chunk)?;
    hash.update(chunk);
    let len_u64 =
        u64::try_from(chunk.len()).map_err(|_| invalid_data("pack chunk length overflow"))?;
    *off = off
        .checked_add(len_u64)
        .ok_or_else(|| invalid_data("pack offset overflow"))?;
    Ok(())
}

/// Writes `objects` into a new compressed `.pack` and sorted `.idx` under `packs_dir`,
/// publishing `.pack` then `.idx` atomically with fsync.
///
/// Every object in `objects` must use `alg`. Duplicate `ObjectId`s are deduplicated.
pub(crate) fn write_pack(
    packs_dir: &Path,
    alg: HashAlgorithm,
    mut objects: Vec<(ObjectId, Vec<u8>)>,
) -> Result<PackSummary, KernelError> {
    if objects.is_empty() {
        return Err(KernelError::InvalidParams("cannot write an empty packfile"));
    }
    for (id, bytes) in &objects {
        if id.alg() != alg {
            return Err(KernelError::InvalidParams(
                "packfile objects must share one hash algorithm",
            ));
        }
        if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_OBJECT_LEN) {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "object exceeds 256 MiB").into(),
            );
        }
    }

    objects.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
    objects.dedup_by(|a, b| a.0 == b.0);

    let count_u32 = u32::try_from(objects.len())
        .map_err(|_| KernelError::InvalidParams("too many objects for one packfile"))?;

    let encoded_entries = super::try_map_parallel(&objects, |(_, raw)| {
        let uncompressed_len =
            u32::try_from(raw.len()).map_err(|_| invalid_data("object length exceeds u32"))?;
        let compressed = lz4_flex::block::compress(raw);
        let (comp, compressed_opt) = if compressed.len() < raw.len() {
            (COMP_LZ4, Some(compressed))
        } else {
            (COMP_RAW, None)
        };
        let payload = compressed_opt.as_deref().unwrap_or(raw.as_slice());
        let stored_len =
            u32::try_from(payload.len()).map_err(|_| invalid_data("stored length exceeds u32"))?;

        let mut entry_hdr = [0u8; ENTRY_HEADER_LEN];
        if let Some(slot) = entry_hdr.get_mut(0) {
            *slot = comp;
        }
        if let Some(slot) = entry_hdr.get_mut(1..5) {
            slot.copy_from_slice(&uncompressed_len.to_be_bytes());
        }
        if let Some(slot) = entry_hdr.get_mut(5..9) {
            slot.copy_from_slice(&stored_len.to_be_bytes());
        }
        let mut entry_crc = crc32c::crc32c(&entry_hdr);
        entry_crc = crc32c::crc32c_append(entry_crc, payload);
        Ok(EncodedPackEntry {
            entry_hdr,
            compressed: compressed_opt,
            entry_crc,
            entry_crc_bytes: entry_crc.to_be_bytes(),
            uncompressed_len,
            stored_len,
        })
    })?;

    create_dirs_durably(packs_dir)?;
    let (pack_temp, pack_file) = create_temp(packs_dir)?;

    let mut pack_header = [0u8; HEADER_LEN];
    if let Some(slot) = pack_header.get_mut(..8) {
        slot.copy_from_slice(PACK_MAGIC);
    }
    if let Some(slot) = pack_header.get_mut(8) {
        *slot = alg_to_byte(alg);
    }
    if let Some(slot) = pack_header.get_mut(12..16) {
        slot.copy_from_slice(&count_u32.to_be_bytes());
    }

    let mut hash_ctx = aws_lc_rs::digest::Context::new(match alg {
        HashAlgorithm::Sha384 => &aws_lc_rs::digest::SHA384,
        HashAlgorithm::Sha512 => &aws_lc_rs::digest::SHA512,
    });
    let mut pack_crc: u32 = crc32c::crc32c(&pack_header);
    let mut offset: u64 = 0;

    let build_result: Result<(Vec<IndexEntry>, u64, u64), KernelError> = (|| {
        let mut pack_writer = io::BufWriter::with_capacity(PACK_WRITE_BUF_CAPACITY, pack_file);
        write_pack_chunk(&mut pack_writer, &mut hash_ctx, &mut offset, &pack_header)?;

        let mut index_entries = Vec::with_capacity(objects.len());
        let mut total_uncompressed: u64 = 0;

        for ((id, raw), entry) in objects.iter().zip(encoded_entries.iter()) {
            let entry_offset = offset;
            total_uncompressed =
                total_uncompressed.saturating_add(u64::from(entry.uncompressed_len));
            let payload = entry.compressed.as_deref().unwrap_or(raw.as_slice());

            write_pack_chunk(
                &mut pack_writer,
                &mut hash_ctx,
                &mut offset,
                &entry.entry_hdr,
            )?;
            write_pack_chunk(&mut pack_writer, &mut hash_ctx, &mut offset, payload)?;
            write_pack_chunk(
                &mut pack_writer,
                &mut hash_ctx,
                &mut offset,
                &entry.entry_crc_bytes,
            )?;

            let entry_body_len = ENTRY_HEADER_LEN
                .checked_add(payload.len())
                .ok_or_else(|| invalid_data("pack entry length overflow"))?;
            pack_crc = combine_prefix_crc(pack_crc, entry.entry_crc, entry_body_len);
            pack_crc = crc32c::crc32c_append(pack_crc, &entry.entry_crc_bytes);

            index_entries.push(IndexEntry {
                digest: id.digest().to_vec(),
                offset: entry_offset,
                stored_len: entry.stored_len,
                uncompressed_len: entry.uncompressed_len,
            });
        }

        let trailer = pack_crc.to_be_bytes();
        pack_writer.write_all(&trailer)?;
        hash_ctx.update(&trailer);
        let pack_bytes = offset
            .checked_add(u64::try_from(TRAILER_LEN).unwrap_or(4))
            .ok_or_else(|| invalid_data("pack total length overflow"))?;
        let pack_file = pack_writer.into_inner().map_err(|e| e.into_error())?;
        pack_file.sync_data()?;
        Ok((index_entries, total_uncompressed, pack_bytes))
    })();

    let (index_entries, uncompressed_bytes, pack_bytes) = match build_result {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&pack_temp);
            return Err(e);
        }
    };

    let pack_digest = hash_ctx.finish();
    let id_slice = pack_digest
        .as_ref()
        .get(..16)
        .unwrap_or_else(|| pack_digest.as_ref());
    let base_name = format!("pack-{}", hex::encode(id_slice));
    let pack_path = packs_dir.join(format!("{base_name}.pack"));
    let idx_path = packs_dir.join(format!("{base_name}.idx"));

    if let Err(e) = fs::rename(&pack_temp, &pack_path) {
        let _ = fs::remove_file(&pack_temp);
        return Err(e.into());
    }
    sync_dir(packs_dir)?;

    #[cfg(test)]
    publish_hook::check_before_idx()?;

    // Build and atomically publish the sorted index.
    let digest_len_u8 =
        u8::try_from(alg.len()).map_err(|_| invalid_data("digest length exceeds u8"))?;
    let mut idx_bytes_buf = Vec::new();
    let record_len = alg.len().saturating_add(IDX_RECORD_META_LEN);
    let expected_idx_len = HEADER_LEN
        .saturating_add(index_entries.len().saturating_mul(record_len))
        .saturating_add(TRAILER_LEN);
    idx_bytes_buf
        .try_reserve_exact(expected_idx_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;

    let mut idx_header = [0u8; HEADER_LEN];
    if let Some(slot) = idx_header.get_mut(..8) {
        slot.copy_from_slice(IDX_MAGIC);
    }
    if let Some(slot) = idx_header.get_mut(8) {
        *slot = alg_to_byte(alg);
    }
    if let Some(slot) = idx_header.get_mut(9) {
        *slot = digest_len_u8;
    }
    if let Some(slot) = idx_header.get_mut(12..16) {
        slot.copy_from_slice(&count_u32.to_be_bytes());
    }
    idx_bytes_buf.extend_from_slice(&idx_header);

    for entry in &index_entries {
        idx_bytes_buf.extend_from_slice(&entry.digest);
        idx_bytes_buf.extend_from_slice(&entry.offset.to_be_bytes());
        idx_bytes_buf.extend_from_slice(&entry.stored_len.to_be_bytes());
        idx_bytes_buf.extend_from_slice(&entry.uncompressed_len.to_be_bytes());
    }

    let idx_crc = crc32c::crc32c(&idx_bytes_buf);
    idx_bytes_buf.extend_from_slice(&idx_crc.to_be_bytes());

    let (idx_temp, mut idx_file) = create_temp(packs_dir)?;
    let idx_write = idx_file
        .write_all(&idx_bytes_buf)
        .and_then(|()| idx_file.sync_data())
        .and_then(|()| {
            drop(idx_file);
            fs::rename(&idx_temp, &idx_path)
        });
    if let Err(e) = idx_write {
        let _ = fs::remove_file(&idx_temp);
        return Err(e.into());
    }
    sync_dir(packs_dir)?;

    let idx_bytes =
        u64::try_from(idx_bytes_buf.len()).map_err(|_| invalid_data("index length exceeds u64"))?;
    let object_count = u64::from(count_u32);

    Ok(PackSummary {
        pack_path,
        idx_path,
        object_count,
        uncompressed_bytes,
        pack_bytes,
        idx_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Canonical;
    use crate::object::Blob;
    use crate::store::test_dir::TestDir;

    #[test]
    fn round_trip_compressed_and_raw_objects() {
        let dir = TestDir::new("pack-roundtrip");
        let packs = dir.path().join("packs");

        // Highly compressible blob
        let compressible = Blob {
            content: vec![b'A'; 16_384],
        }
        .encode()
        .unwrap();
        let id1 = ObjectId::of_encoded(HashAlgorithm::Sha384, &compressible);

        // Tiny / incompressible blob
        let tiny = Blob {
            content: b"hi".to_vec(),
        }
        .encode()
        .unwrap();
        let id2 = ObjectId::of_encoded(HashAlgorithm::Sha384, &tiny);

        // Random incompressible blob
        let mut rand_bytes = vec![0u8; 4096];
        aws_lc_rs::rand::fill(&mut rand_bytes).unwrap();
        let random_blob = Blob {
            content: rand_bytes,
        }
        .encode()
        .unwrap();
        let id3 = ObjectId::of_encoded(HashAlgorithm::Sha384, &random_blob);

        let summary = write_pack(
            &packs,
            HashAlgorithm::Sha384,
            vec![
                (id1.clone(), compressible.clone()),
                (id2.clone(), tiny.clone()),
                (id3.clone(), random_blob.clone()),
                // Duplicate should be deduplicated
                (id1.clone(), compressible.clone()),
            ],
        )
        .unwrap();

        assert_eq!(summary.object_count, 3);
        assert!(
            summary.pack_bytes < summary.uncompressed_bytes,
            "expected compression: pack={} uncompressed={}",
            summary.pack_bytes,
            summary.uncompressed_bytes
        );

        assert!(contains_in_packs(&packs, &id1).unwrap());
        assert!(contains_in_packs(&packs, &id2).unwrap());
        assert!(contains_in_packs(&packs, &id3).unwrap());
        assert_eq!(get_from_packs(&packs, &id1).unwrap(), Some(compressible));
        assert_eq!(get_from_packs(&packs, &id2).unwrap(), Some(tiny));
        assert_eq!(get_from_packs(&packs, &id3).unwrap(), Some(random_blob));

        let missing = ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing");
        assert!(!contains_in_packs(&packs, &missing).unwrap());
        assert_eq!(get_from_packs(&packs, &missing).unwrap(), None);
    }

    #[test]
    fn corrupt_pack_payload_returns_integrity_error() {
        let dir = TestDir::new("pack-corrupt");
        let packs = dir.path().join("packs");

        let blob = Blob {
            content: b"hello packfile world ".repeat(100),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

        let summary = write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).unwrap();

        // Flip a byte inside the pack payload
        let mut data = fs::read(&summary.pack_path).unwrap();
        let mid = data.len() / 2;
        data[mid] ^= 0xFF;
        fs::write(&summary.pack_path, &data).unwrap();

        assert!(matches!(
            get_from_packs(&packs, &id),
            Err(KernelError::Integrity(ref got)) if *got == id
        ));
    }

    #[test]
    fn corrupt_index_returns_invalid_data() {
        let dir = TestDir::new("idx-corrupt");
        let packs = dir.path().join("packs");

        let blob = Blob {
            content: b"indexed".to_vec(),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

        let summary = write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).unwrap();

        let mut idx = fs::read(&summary.idx_path).unwrap();
        idx[HEADER_LEN + 1] ^= 0x01;
        fs::write(&summary.idx_path, &idx).unwrap();

        assert!(matches!(
            get_from_packs(&packs, &id),
            Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn simulated_crash_before_idx_publish_leaves_pack_orphaned() {
        let dir = TestDir::new("pack-crash");
        let packs = dir.path().join("packs");

        let blob = Blob {
            content: b"crash test".to_vec(),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

        publish_hook::fail_before_idx();
        assert!(write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).is_err());

        // No published index exists, so readers ignore the orphaned .pack.
        assert!(!contains_in_packs(&packs, &id).unwrap());
        assert_eq!(get_from_packs(&packs, &id).unwrap(), None);

        // Orphaned .pack is discoverable for GC cleanup.
        let orphans = list_orphaned_packs(&packs).unwrap();
        assert_eq!(orphans.len(), 1);
    }

    #[test]
    fn write_pack_produces_byte_identical_pack_and_index_across_orders() {
        let dir_a = TestDir::new("pack-det-a");
        let dir_b = TestDir::new("pack-det-b");
        let packs_a = dir_a.path().join("packs");
        let packs_b = dir_b.path().join("packs");

        let mut objects: Vec<(ObjectId, Vec<u8>)> = (0..64)
            .map(|i| {
                let content = if i % 3 == 0 {
                    vec![u8::try_from(i).unwrap(); 2048]
                } else {
                    format!("deterministic-entry-{i}").into_bytes()
                };
                let encoded = Blob { content }.encode().unwrap();
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
                (id, encoded)
            })
            .collect();

        let sum_a = write_pack(&packs_a, HashAlgorithm::Sha384, objects.clone()).unwrap();
        objects.reverse();
        objects.push(objects[0].clone());
        let sum_b = write_pack(&packs_b, HashAlgorithm::Sha384, objects).unwrap();

        assert_eq!(sum_a.object_count, sum_b.object_count);
        assert_eq!(sum_a.pack_bytes, sum_b.pack_bytes);
        assert_eq!(sum_a.idx_bytes, sum_b.idx_bytes);
        assert_eq!(sum_a.pack_path.file_name(), sum_b.pack_path.file_name());
        assert_eq!(
            fs::read(&sum_a.pack_path).unwrap(),
            fs::read(&sum_b.pack_path).unwrap()
        );
        assert_eq!(
            fs::read(&sum_a.idx_path).unwrap(),
            fs::read(&sum_b.idx_path).unwrap()
        );
    }

    #[test]
    fn pack_trailer_crc_matches_full_scan_across_raw_and_lz4_entries() {
        let dir = TestDir::new("pack-trailer-crc");
        let packs = dir.path().join("packs");

        let compressible = Blob {
            content: vec![b'Z'; 12_288],
        }
        .encode()
        .unwrap();
        let id_lz4 = ObjectId::of_encoded(HashAlgorithm::Sha384, &compressible);

        let tiny = Blob {
            content: b"raw".to_vec(),
        }
        .encode()
        .unwrap();
        let id_tiny = ObjectId::of_encoded(HashAlgorithm::Sha384, &tiny);

        let empty = Blob {
            content: Vec::new(),
        }
        .encode()
        .unwrap();
        let id_empty = ObjectId::of_encoded(HashAlgorithm::Sha384, &empty);

        let mut rand_bytes = vec![0u8; 4096];
        aws_lc_rs::rand::fill(&mut rand_bytes).unwrap();
        let random_blob = Blob {
            content: rand_bytes,
        }
        .encode()
        .unwrap();
        let id_raw = ObjectId::of_encoded(HashAlgorithm::Sha384, &random_blob);

        let summary = write_pack(
            &packs,
            HashAlgorithm::Sha384,
            vec![
                (id_lz4.clone(), compressible.clone()),
                (id_tiny.clone(), tiny.clone()),
                (id_empty.clone(), empty.clone()),
                (id_raw.clone(), random_blob.clone()),
            ],
        )
        .unwrap();

        let pack_bytes = fs::read(&summary.pack_path).unwrap();
        assert_eq!(u64::try_from(pack_bytes.len()).unwrap(), summary.pack_bytes);
        assert!(pack_bytes.len() > HEADER_LEN + TRAILER_LEN);

        let body_len = pack_bytes.len() - TRAILER_LEN;
        let expected_crc = crc32c::crc32c(&pack_bytes[..body_len]);
        let actual_crc = u32::from_be_bytes(pack_bytes[body_len..].try_into().unwrap());
        assert_eq!(actual_crc, expected_crc);

        // Verify both raw and LZ4 entries are present in the written pack.
        let mut saw_raw = false;
        let mut saw_lz4 = false;
        let mut pos = HEADER_LEN;
        while pos < body_len {
            let comp = pack_bytes[pos];
            match comp {
                COMP_RAW => saw_raw = true,
                COMP_LZ4 => saw_lz4 = true,
                other => panic!("unexpected compression flag {other}"),
            }
            let stored_len =
                u32::from_be_bytes(pack_bytes[pos + 5..pos + 9].try_into().unwrap()) as usize;
            pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
        }
        assert_eq!(pos, body_len);
        assert!(saw_raw, "expected at least one raw entry");
        assert!(saw_lz4, "expected at least one LZ4 entry");

        assert_eq!(get_from_packs(&packs, &id_lz4).unwrap(), Some(compressible));
        assert_eq!(get_from_packs(&packs, &id_tiny).unwrap(), Some(tiny));
        assert_eq!(get_from_packs(&packs, &id_empty).unwrap(), Some(empty));
        assert_eq!(get_from_packs(&packs, &id_raw).unwrap(), Some(random_blob));
    }
}
