//! Self-describing loose object compression framing.
//!
//! Canonical objects always begin with an ASCII domain tag (`pqvcs/...`), so a
//! leading NUL byte unambiguously distinguishes compressed loose files from
//! legacy uncompressed loose files:
//!
//! ```text
//! [0x00] [b"ORDLO\x01" (6 bytes)] [codec: u8] [uncompressed_len: u32 BE] [compressed payload...]
//! ```
//!
//! When compression does not strictly reduce total on-disk byte size below the
//! raw canonical payload, writers store the raw canonical bytes verbatim.

use std::borrow::Cow;
use std::io::{self, Read};
use std::path::Path;
use std::sync::OnceLock;

use crate::zstd_codec;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file;
use pqvcs_kernel::store::{check_object_len, object_too_large, MAX_OBJECT_LEN};

pub(super) fn existing_loose_object_is_valid(path: &Path, id: &ObjectId) -> io::Result<bool> {
    match read_object(path) {
        Ok(bytes) => Ok(decode_loose_bytes(id, bytes)
            .and_then(|canonical| pqvcs_kernel::store::verified(id, canonical))
            .is_ok()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn fs_get_if_prefix(
    store: &super::FsStore,
    id: &ObjectId,
    prefix: &[u8],
    max_uncompressed_len_hint: Option<u64>,
) -> Result<Option<Vec<u8>>, KernelError> {
    use pqvcs_kernel::store::ObjectStore;
    if let Some(uncompressed_len) = store.pack_cache.lookup_uncompressed_len_cached(id)? {
        if max_uncompressed_len_hint.is_some_and(|limit| u64::from(uncompressed_len) > limit) {
            return Ok(None);
        }
        let raw = store.get(id)?;
        return Ok(raw.starts_with(prefix).then_some(raw));
    }
    match probe_loose_prefix(&store.object_path(id), prefix, max_uncompressed_len_hint) {
        Ok(false) => Ok(None),
        Ok(true) => {
            let raw = store.read_loose_or_pack_fallback(id)?;
            Ok(raw.starts_with(prefix).then_some(raw))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let Some(uncompressed_len) = store.pack_cache.lookup_uncompressed_len(id)? else {
                return Err(KernelError::NotFound(id.clone()));
            };
            if max_uncompressed_len_hint.is_some_and(|limit| u64::from(uncompressed_len) > limit) {
                return Ok(None);
            }
            let raw = store.get(id)?;
            Ok(raw.starts_with(prefix).then_some(raw))
        }
        Err(e) => Err(e.into()),
    }
}

pub(super) fn read_object(path: &Path) -> io::Result<Vec<u8>> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    read_object_from(file, metadata.len())
}

/// Probes the leading header or domain-tag bytes of a loose object file at
/// `path` without reading, decompressing, or hashing the full file.
///
/// Returns `Ok(false)` when the file is proven not to match `prefix` (for raw
/// uncompressed loose files) or exceeds `max_uncompressed_len_hint` (for
/// compressed loose files carrying a valid `ORDLO\x01` header). Returns
/// `Ok(true)` when the caller should perform a full verified read (including on
/// empty or malformed headers so integrity errors are preserved).
pub(super) fn probe_loose_prefix(
    path: &Path,
    prefix: &[u8],
    max_uncompressed_len_hint: Option<u64>,
) -> io::Result<bool> {
    let (mut file, _metadata) = regular_file::open_with_metadata(path, false)?;
    let read_len = LOOSE_HEADER_LEN.max(prefix.len());
    let mut stack_buf = [0u8; 64];
    let mut heap_buf = Vec::new();
    let buf: &mut [u8] = if let Some(slice) = stack_buf.get_mut(..read_len) {
        slice
    } else {
        heap_buf.resize(read_len, 0);
        heap_buf.as_mut_slice()
    };

    let mut filled: usize = 0;
    while filled < read_len {
        let Some(dst) = buf.get_mut(filled..) else {
            break;
        };
        match file.read(dst) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let Some(sample) = buf.get(..filled) else {
        return Ok(true);
    };
    if sample.is_empty() {
        // Preserve integrity error reporting on empty/torn loose files.
        return Ok(true);
    }
    if sample.first() == Some(&0) {
        if let Some(header) = sample.get(..LOOSE_HEADER_LEN)
            && header.get(..7) == Some(LOOSE_MAGIC.as_slice())
            && let Some(len_slice) = header.get(8..12)
            && let Ok(len_bytes) = <[u8; 4]>::try_from(len_slice)
        {
            let uncompressed_len = u32::from_be_bytes(len_bytes);
            if max_uncompressed_len_hint.is_some_and(|limit| u64::from(uncompressed_len) > limit) {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    Ok(sample.starts_with(prefix))
}

#[doc(hidden)]
pub fn read_object_from(mut reader: impl Read, hinted_len: u64) -> io::Result<Vec<u8>> {
    check_object_len(hinted_len)?;
    let hinted_usize = usize::try_from(hinted_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "object length exceeds addressable memory",
        )
    })?;
    let buf_len = hinted_usize.checked_add(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "object length exceeds addressable memory",
        )
    })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(buf_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    bytes.resize(buf_len, 0);

    let mut filled: usize = 0;
    let mut saw_read = false;
    while !saw_read || filled < hinted_usize {
        let Some(dst) = bytes.get_mut(filled..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => {
                saw_read = true;
                filled = filled.saturating_add(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    bytes.truncate(filled);

    if filled > hinted_usize {
        let filled_u64 = u64::try_from(filled).map_err(|_| object_too_large())?;
        let remaining = MAX_OBJECT_LEN.saturating_add(1).saturating_sub(filled_u64);
        reader.take(remaining).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_OBJECT_LEN) {
            return Err(object_too_large());
        }
    }
    Ok(bytes)
}

/// Leading NUL + 6-byte versioned magic tag for compressed loose object files.
pub(crate) const LOOSE_MAGIC: &[u8; 7] = b"\0ORDLO\x01";

/// Fixed header size: 7-byte magic + 1-byte codec + 4-byte BE uncompressed length.
pub(crate) const LOOSE_HEADER_LEN: usize = 12;

/// LZ4 block codec for compressed loose objects.
pub(crate) const LOOSE_COMP_LZ4: u8 = 1;

/// Zstandard codec for compressed loose objects.
pub(crate) const LOOSE_COMP_ZSTD: u8 = 2;

static LOOSE_COMPRESSION_DISABLED: OnceLock<bool> = OnceLock::new();

fn loose_compression_disabled() -> bool {
    *LOOSE_COMPRESSION_DISABLED
        .get_or_init(|| std::env::var_os("ORD_LOOSE_COMPRESSION").is_some_and(|v| v == "0"))
}

/// Encodes canonical object bytes for loose on-disk storage, returning a framed
/// compressed payload when it is strictly smaller than `canonical`, or
/// borrowing `canonical` raw otherwise.
pub(super) fn encode_loose_bytes(canonical: &[u8]) -> Cow<'_, [u8]> {
    encode_loose_bytes_with_enabled(canonical, !loose_compression_disabled())
}

/// Encodes canonical object bytes for loose on-disk storage with explicit
/// compression enablement (mirroring `ORD_LOOSE_COMPRESSION` without mutating
/// process environment state).
#[doc(hidden)]
pub fn encode_loose_bytes_with_enabled(canonical: &[u8], enabled: bool) -> Cow<'_, [u8]> {
    if !enabled || canonical.len() <= LOOSE_HEADER_LEN {
        return Cow::Borrowed(canonical);
    }
    let Ok(uncompressed_len) = u32::try_from(canonical.len()) else {
        return Cow::Borrowed(canonical);
    };

    let payload = zstd_codec::canonical_payload(canonical);
    if zstd_codec::has_compressed_magic(payload) {
        return Cow::Borrowed(canonical);
    }
    if payload.len() > zstd_codec::PREFIX_PROBE_THRESHOLD
        && let Some(sample) = payload.get(..zstd_codec::PREFIX_PROBE_LEN)
        && !zstd_codec::probe_loose_compressible(sample, zstd_codec::PREFIX_PROBE_MAX_COMPRESSED)
    {
        return Cow::Borrowed(canonical);
    }

    let [m0, m1, m2, m3, m4, m5, m6] = *LOOSE_MAGIC;
    let [l0, l1, l2, l3] = uncompressed_len.to_be_bytes();
    let header = [m0, m1, m2, m3, m4, m5, m6, LOOSE_COMP_ZSTD, l0, l1, l2, l3];
    match zstd_codec::compress_loose_framed(&header, canonical) {
        Some(framed) => Cow::Owned(framed),
        None => Cow::Borrowed(canonical),
    }
}

/// Decodes loose object bytes read from disk. Legacy raw loose files (not
/// starting with NUL) are returned unchanged; NUL-prefixed compressed loose
/// files are validated and decompressed into a bounded buffer capped by
/// [`MAX_OBJECT_LEN`].
pub fn decode_loose_bytes(id: &ObjectId, disk_bytes: Vec<u8>) -> Result<Vec<u8>, KernelError> {
    if disk_bytes.first() != Some(&0) {
        return Ok(disk_bytes);
    }
    let header = disk_bytes
        .get(..LOOSE_HEADER_LEN)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if header.get(..7) != Some(LOOSE_MAGIC.as_slice()) {
        return Err(KernelError::Integrity(id.clone()));
    }
    let codec = *header
        .get(7)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let len_bytes: [u8; 4] = header
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let uncompressed_len = u32::from_be_bytes(len_bytes);
    if u64::from(uncompressed_len) > MAX_OBJECT_LEN {
        return Err(KernelError::Integrity(id.clone()));
    }
    let uncompressed_usize =
        usize::try_from(uncompressed_len).map_err(|_| KernelError::Integrity(id.clone()))?;
    let payload = disk_bytes
        .get(LOOSE_HEADER_LEN..)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;

    match codec {
        LOOSE_COMP_LZ4 => {
            let decompressed = lz4_flex::block::decompress(payload, uncompressed_usize)
                .map_err(|_| KernelError::Integrity(id.clone()))?;
            if decompressed.len() != uncompressed_usize {
                return Err(KernelError::Integrity(id.clone()));
            }
            Ok(decompressed)
        }
        LOOSE_COMP_ZSTD => zstd_codec::decompress_exact(id, payload, uncompressed_usize),
        _ => Err(KernelError::Integrity(id.clone())),
    }
}

/// Decodes loose SHA-384 object bytes given a raw 48-byte digest.
pub fn decode_loose_sha384_bytes(
    digest: &[u8; 48],
    disk_bytes: Vec<u8>,
) -> Result<Vec<u8>, KernelError> {
    let id = ObjectId::from_digest(pqvcs_kernel::hash::HashAlgorithm::Sha384, digest)?;
    decode_loose_bytes(&id, disk_bytes)
}

/// Decodes loose SHA-384 object bytes given a 96-character lowercase hex digest.
pub fn decode_loose_sha384_hex(
    hex_digest: &str,
    disk_bytes: Vec<u8>,
) -> Result<Vec<u8>, KernelError> {
    let mut digest = [0u8; 48];
    hex::decode_to_slice(hex_digest, &mut digest)
        .map_err(|_| KernelError::InvalidParams("invalid sha384 hex digest"))?;
    decode_loose_sha384_bytes(&digest, disk_bytes)
}

/// Copies a sharded `.ord/objects/sha384` directory into `dest` with every
/// loose object decoded to its canonical uncompressed bytes.
pub fn materialize_decoded_sha384_dir(
    src_sha384_dir: &std::path::Path,
    dest: &std::path::Path,
) -> Result<std::path::PathBuf, KernelError> {
    std::fs::create_dir_all(dest)?;
    if !src_sha384_dir.is_dir() {
        return Ok(dest.to_path_buf());
    }
    for fanout in std::fs::read_dir(src_sha384_dir)? {
        let fanout = fanout?;
        if !fanout.file_type()?.is_dir() {
            continue;
        }
        let fanout_name = fanout.file_name().to_string_lossy().into_owned();
        let dest_fanout = dest.join(&fanout_name);
        std::fs::create_dir_all(&dest_fanout)?;
        for leaf in std::fs::read_dir(fanout.path())? {
            let leaf = leaf?;
            if !leaf.file_type()?.is_file() {
                continue;
            }
            let leaf_name = leaf.file_name().to_string_lossy().into_owned();
            let raw = std::fs::read(leaf.path())?;
            let canonical = decode_loose_sha384_hex(&format!("{fanout_name}{leaf_name}"), raw)?;
            std::fs::write(dest_fanout.join(&leaf_name), canonical)?;
        }
    }
    Ok(dest.to_path_buf())
}

pub(super) fn fs_contains(store: &super::FsStore, id: &ObjectId) -> Result<bool, KernelError> {
    let checked = match store.pack_cache.contains_cached_checked(id)? {
        crate::pack_cache::CachedContains::Hit => return Ok(true),
        crate::pack_cache::CachedContains::Miss(checked) => checked,
    };
    if store.loose_path_exists(&store.object_path(id))? {
        return Ok(true);
    }
    store.pack_cache.contains_after_miss(id, checked.as_ref())
}

pub(super) fn fs_contains_with_snapshot(
    store: &super::FsStore,
    id: &ObjectId,
    snapshot: &crate::pack_cache::PackIndexSnapshot,
) -> Result<bool, KernelError> {
    if snapshot.contains(id)? || store.loose_path_exists(&store.object_path(id))? {
        return Ok(true);
    }
    store.pack_cache.contains_after_miss(id, Some(snapshot))
}

pub(super) fn fs_contains_batch(
    store: &super::FsStore,
    ids: &[&ObjectId],
) -> Result<Vec<bool>, KernelError> {
    match ids {
        [] => return Ok(Vec::new()),
        [single] => return Ok(vec![fs_contains(store, single)?]),
        _ => {}
    }
    let snapshot = store.pack_index_snapshot()?;
    pqvcs_kernel::store::try_map_parallel(ids, |id| {
        Ok(snapshot.contains(id)? || store.loose_path_exists(&store.object_path(id))?)
    })
}

pub(super) fn fs_get_batch_with_bytes(
    store: &super::FsStore,
    ids: &[&ObjectId],
    total_bytes: usize,
) -> Result<Vec<Vec<u8>>, KernelError> {
    use pqvcs_kernel::store::{
        try_map_parallel, try_map_parallel_with_bytes, ObjectStore as _, PARALLEL_MIN_BYTES,
    };

    match ids {
        [] => return Ok(Vec::new()),
        [single] => return Ok(vec![store.get(single)?]),
        _ => {}
    }
    let pack_snapshot = store.pack_cache.read_snapshot()?;
    let fetch = |id: &&ObjectId| store.get_with_snapshot(id, &pack_snapshot);
    if total_bytes >= PARALLEL_MIN_BYTES {
        try_map_parallel_with_bytes(ids, total_bytes, fetch)
    } else {
        try_map_parallel(ids, fetch)
    }
}
