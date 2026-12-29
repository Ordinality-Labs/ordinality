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
    if loose_compression_disabled() {
        return Cow::Borrowed(canonical);
    }
    if canonical.len() <= LOOSE_HEADER_LEN {
        return Cow::Borrowed(canonical);
    }
    let Ok(uncompressed_len) = u32::try_from(canonical.len()) else {
        return Cow::Borrowed(canonical);
    };
    let Ok(compressed) = zstd_codec::compress_loose(canonical) else {
        return Cow::Borrowed(canonical);
    };
    let Some(framed_len) = LOOSE_HEADER_LEN.checked_add(compressed.len()) else {
        return Cow::Borrowed(canonical);
    };
    if framed_len >= canonical.len() {
        return Cow::Borrowed(canonical);
    }
    let mut out = Vec::with_capacity(framed_len);
    out.extend_from_slice(LOOSE_MAGIC);
    out.push(LOOSE_COMP_ZSTD);
    out.extend_from_slice(&uncompressed_len.to_be_bytes());
    out.extend_from_slice(&compressed);
    Cow::Owned(out)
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
