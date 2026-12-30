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

pub(super) fn read_object(path: &Path) -> io::Result<Vec<u8>> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    read_object_from(file, metadata.len())
}

fn uncompressed_len_may_match(
    uncompressed_len: u32,
    prefix_len: usize,
    max_uncompressed_len: Option<u64>,
) -> bool {
    let len = u64::from(uncompressed_len);
    if len > MAX_OBJECT_LEN {
        return true;
    }
    let min_len = u64::try_from(prefix_len).unwrap_or(u64::MAX);
    if len < min_len {
        return false;
    }
    !max_uncompressed_len.is_some_and(|max| len > max)
}

fn read_prefix_bytes(mut reader: impl Read, dst: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let Some(slice) = dst.get_mut(filled..) else {
            break;
        };
        match reader.read(slice) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

pub(super) fn probe_loose_file(
    path: &Path,
    prefix: &[u8],
    max_uncompressed_len: Option<u64>,
) -> io::Result<bool> {
    let (file, _metadata) = regular_file::open_with_metadata(path, false)?;
    let need = prefix.len().max(LOOSE_HEADER_LEN);
    let mut stack_buf = [0u8; 64];
    let mut heap_buf;
    let buf: &mut [u8] = if let Some(slice) = stack_buf.get_mut(..need) {
        slice
    } else {
        heap_buf = vec![0u8; need];
        heap_buf.as_mut_slice()
    };
    let filled = read_prefix_bytes(file, buf)?;
    let Some(sample) = buf.get(..filled) else {
        return Ok(true);
    };
    if sample.is_empty() {
        return Ok(true);
    }
    if sample.first() == Some(&0) {
        let Some(header) = sample.get(..LOOSE_HEADER_LEN) else {
            return Ok(true);
        };
        if header.get(..7) != Some(LOOSE_MAGIC.as_slice()) {
            return Ok(true);
        }
        let Some(len_bytes) = header.get(8..12).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
            return Ok(true);
        };
        return Ok(uncompressed_len_may_match(
            u32::from_be_bytes(len_bytes),
            prefix.len(),
            max_uncompressed_len,
        ));
    }
    Ok(sample.starts_with(prefix))
}

pub(super) fn probe_may_have_prefix(
    store: &super::FsStore,
    id: &ObjectId,
    prefix: &[u8],
    max_uncompressed_len: Option<u64>,
) -> Result<bool, KernelError> {
    if let Some(len) = store.pack_cache.snapshot()?.lookup_uncompressed_len(id)? {
        return Ok(uncompressed_len_may_match(
            len,
            prefix.len(),
            max_uncompressed_len,
        ));
    }
    match probe_loose_file(&store.object_path(id), prefix, max_uncompressed_len) {
        Ok(res) => Ok(res),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn existing_loose_object_is_valid(path: &Path, id: &ObjectId) -> io::Result<bool> {
    match read_object(path) {
        Ok(bytes) => Ok(decode_loose_bytes(id, bytes)
            .and_then(|canonical| pqvcs_kernel::store::verified(id, canonical))
            .is_ok()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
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

/// Canonical `Blob` domain tag prefix (`pqvcs/blob/v1\0`), followed by a 4-byte BE length.
const BLOB_HEADER_PREFIX: &[u8] = b"pqvcs/blob/v1\0";
/// Total canonical `Blob` header length (`14 + 4 = 18`).
const BLOB_HEADER_LEN: usize = 18;

/// Canonical `Chunk` domain tag prefix (`pqvcs/chunk/v1\0`), followed by a 4-byte BE length.
const CHUNK_HEADER_PREFIX: &[u8] = b"pqvcs/chunk/v1\0";
/// Total canonical `Chunk` header length (`15 + 4 = 19`).
const CHUNK_HEADER_LEN: usize = pqvcs_kernel::object::CHUNK_HEADER_LEN;

/// Payload size threshold above which a bounded prefix sample is probed before
/// attempting full loose-object Zstd compression (16 KiB).
const PREFIX_PROBE_THRESHOLD: usize = 16_384;

/// Number of leading payload bytes sampled by the prefix probe (8 KiB).
const PREFIX_PROBE_LEN: usize = 8_192;

/// Maximum compressed sample size that satisfies at least 5% shrinkage on
/// `PREFIX_PROBE_LEN` bytes (`8192 * 95 / 100 = 7782`).
const PREFIX_PROBE_MAX_COMPRESSED: usize = 7_782;

/// Leading magic signatures of common already-compressed binary formats.
const COMPRESSED_MAGIC_PREFIXES: &[&[u8]] = &[
    &[0x28, 0xB5, 0x2F, 0xFD],                         // Zstd
    &[0x1F, 0x8B, 0x08],                               // Gzip
    &[0x50, 0x4B, 0x03, 0x04],                         // ZIP
    &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], // PNG
    &[0xFF, 0xD8, 0xFF],                               // JPEG
    &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00],             // XZ
    b"wOF2",                                           // WOFF2
    &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],             // 7z
    b"BZh",                                            // bzip2
    &[0x04, 0x22, 0x4D, 0x18],                         // LZ4 frame
];

static LOOSE_COMPRESSION_DISABLED: OnceLock<bool> = OnceLock::new();

fn loose_compression_disabled() -> bool {
    *LOOSE_COMPRESSION_DISABLED
        .get_or_init(|| std::env::var_os("ORD_LOOSE_COMPRESSION").is_some_and(|v| v == "0"))
}

fn canonical_payload(canonical: &[u8]) -> &[u8] {
    if canonical.starts_with(BLOB_HEADER_PREFIX) {
        if let Some(payload) = canonical.get(BLOB_HEADER_LEN..) {
            return payload;
        }
    } else if canonical.starts_with(CHUNK_HEADER_PREFIX)
        && let Some(payload) = canonical.get(CHUNK_HEADER_LEN..)
    {
        return payload;
    }
    canonical
}

fn has_compressed_magic(payload: &[u8]) -> bool {
    COMPRESSED_MAGIC_PREFIXES
        .iter()
        .any(|magic| payload.starts_with(magic))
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

    let payload = canonical_payload(canonical);
    if has_compressed_magic(payload) {
        return Cow::Borrowed(canonical);
    }
    if payload.len() > PREFIX_PROBE_THRESHOLD
        && let Some(sample) = payload.get(..PREFIX_PROBE_LEN)
        && !zstd_codec::probe_loose_compressible(sample, PREFIX_PROBE_MAX_COMPRESSED)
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
