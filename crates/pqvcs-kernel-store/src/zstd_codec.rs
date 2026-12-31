//! Bounded Zstandard compression and decompression helpers shared by loose
//! object storage and packfile v3 (`ORDPACK\x03`).

use std::cell::RefCell;
use std::io;

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::MAX_OBJECT_LEN;

/// Fast Zstandard level for loose object writes (`FsStore::put` / `FsStoreBatch`).
const LOOSE_ZSTD_LEVEL: i32 = 1;

/// Balanced Zstandard level for packfile v3 (`ORDPACK\x03`) base objects and deltas.
const PACK_ZSTD_LEVEL: i32 = 3;

/// Canonical `Blob` domain tag prefix (`pqvcs/blob/v1\0`), followed by a 4-byte BE length.
const BLOB_HEADER_PREFIX: &[u8] = b"pqvcs/blob/v1\0";
/// Total canonical `Blob` header length (`14 + 4 = 18`).
const BLOB_HEADER_LEN: usize = 18;

/// Canonical `Chunk` domain tag prefix (`pqvcs/chunk/v1\0`), followed by a 4-byte BE length.
const CHUNK_HEADER_PREFIX: &[u8] = b"pqvcs/chunk/v1\0";
/// Total canonical `Chunk` header length (`15 + 4 = 19`).
const CHUNK_HEADER_LEN: usize = pqvcs_kernel::object::CHUNK_HEADER_LEN;

/// Payload size threshold above which a bounded prefix sample is probed before
/// attempting full Zstd compression (16 KiB).
pub(crate) const PREFIX_PROBE_THRESHOLD: usize = 16_384;

/// Number of leading payload bytes sampled by the prefix probe (8 KiB).
pub(crate) const PREFIX_PROBE_LEN: usize = 8_192;

/// Maximum compressed sample size that satisfies at least 5% shrinkage on
/// `PREFIX_PROBE_LEN` bytes (`8192 * 95 / 100 = 7782`).
pub(crate) const PREFIX_PROBE_MAX_COMPRESSED: usize = 7_782;

/// Leading magic signatures of common already-compressed binary formats.
pub(crate) const COMPRESSED_MAGIC_PREFIXES: &[&[u8]] = &[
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

/// Returns the inner payload slice of a canonical `Blob` or `Chunk` object,
/// falling back to `canonical` itself for other object types or short slices.
pub(crate) fn canonical_payload(canonical: &[u8]) -> &[u8] {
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

/// Returns whether `payload` starts with a known already-compressed binary
/// format magic signature.
pub(crate) fn has_compressed_magic(payload: &[u8]) -> bool {
    COMPRESSED_MAGIC_PREFIXES
        .iter()
        .any(|magic| payload.starts_with(magic))
}

thread_local! {
    static LOOSE_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static LOOSE_PROBE_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static CHECKSUMMED_FAST_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static PACK_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

fn compress_with_tls(
    cell: &'static std::thread::LocalKey<RefCell<Option<zstd::bulk::Compressor<'static>>>>,
    level: i32,
    include_checksum: bool,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    cell.with(|slot| {
        let mut guard = slot.borrow_mut();
        let compressor = match guard.as_mut() {
            Some(c) => c,
            None => {
                let mut c = zstd::bulk::Compressor::new(level)?;
                if include_checksum {
                    c.include_checksum(true)?;
                }
                guard.insert(c)
            }
        };
        compressor.compress(data)
    })
}

fn with_loose_compressor<R>(
    f: impl FnOnce(&mut zstd::bulk::Compressor<'static>) -> io::Result<R>,
) -> io::Result<R> {
    LOOSE_COMPRESSOR.with(|slot| {
        let mut guard = slot.borrow_mut();
        let compressor = match guard.as_mut() {
            Some(c) => c,
            None => guard.insert(zstd::bulk::Compressor::new(LOOSE_ZSTD_LEVEL)?),
        };
        f(compressor)
    })
}

/// Probes whether a bounded payload prefix compresses to at most
/// `max_compressed_len` bytes using the thread-local loose Zstd level-1
/// compressor and a reusable thread-local probe buffer.
pub(super) fn probe_loose_compressible(sample: &[u8], max_compressed_len: usize) -> bool {
    if sample.is_empty() || max_compressed_len == 0 {
        return false;
    }
    LOOSE_PROBE_BUF.with(|buf_cell| {
        let mut buf = buf_cell.borrow_mut();
        if buf.len() < max_compressed_len {
            let extra = max_compressed_len.saturating_sub(buf.len());
            if buf.try_reserve_exact(extra).is_err() {
                return false;
            }
            buf.resize(max_compressed_len, 0);
        }
        let Some(dst) = buf.get_mut(..max_compressed_len) else {
            return false;
        };
        with_loose_compressor(|c| c.compress_to_buffer(sample, dst))
            .is_ok_and(|written| written > 0 && written <= max_compressed_len)
    })
}

/// Compresses `canonical` directly after `header` in a single allocation sized
/// to `canonical.len() - 1`, returning `None` whenever the framed output cannot
/// strictly shrink below `canonical.len()`.
pub(super) fn compress_loose_framed(header: &[u8], canonical: &[u8]) -> Option<Vec<u8>> {
    let max_total_len = canonical.len().checked_sub(1)?;
    if max_total_len <= header.len() {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(max_total_len).ok()?;
    out.extend_from_slice(header);
    out.resize(max_total_len, 0);
    let dst = out.get_mut(header.len()..)?;
    let written = with_loose_compressor(|c| c.compress_to_buffer(canonical, dst)).ok()?;
    if written == 0 {
        return None;
    }
    let total_len = header.len().checked_add(written)?;
    if total_len >= canonical.len() {
        return None;
    }
    out.truncate(total_len);
    Some(out)
}

/// Compresses local metadata bytes using fast Zstd level 1 with an embedded
/// Zstandard content checksum so bit flips in compressed payloads fail closed.
pub(super) fn compress_fast_checksummed(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_with_tls(&CHECKSUMMED_FAST_COMPRESSOR, LOOSE_ZSTD_LEVEL, true, data)
}

/// Compresses packfile v3 delta bytes using a thread-local level-3 Zstd
/// compressor so parallel pack workers run without global mutex contention.
pub(super) fn compress_pack(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_with_tls(&PACK_COMPRESSOR, PACK_ZSTD_LEVEL, false, data)
}

/// Compresses packfile v3 base object bytes using a thread-local level-3 Zstd
/// compressor, guarded by known compressed-format magic checks and a
/// size-gated 8 KiB level-1 prefix compressibility probe.
///
/// Returns `None` when the input is trivially small, matches a known
/// compressed magic prefix, fails the prefix probe (for payloads larger than
/// `PREFIX_PROBE_THRESHOLD`), or does not strictly shrink below `raw.len()`.
pub(crate) fn compress_pack_base(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() <= 1 {
        return None;
    }

    let payload = canonical_payload(raw);
    if has_compressed_magic(payload) {
        return None;
    }
    if payload.len() > PREFIX_PROBE_THRESHOLD
        && let Some(sample) = payload.get(..PREFIX_PROBE_LEN)
        && !probe_loose_compressible(sample, PREFIX_PROBE_MAX_COMPRESSED)
    {
        return None;
    }

    let compressed = compress_pack(raw).ok()?;
    if compressed.is_empty() || compressed.len() >= raw.len() {
        return None;
    }
    Some(compressed)
}

/// Decompresses a Zstandard frame into an exact-size output buffer bounded by
/// `MAX_OBJECT_LEN`, returning an [`io::Error`] on framing, length, or
/// corruption failures.
pub(super) fn decompress_exact_io(compressed: &[u8], expected_len: usize) -> io::Result<Vec<u8>> {
    if compressed.is_empty() || u64::try_from(expected_len).map_or(true, |len| len > MAX_OBJECT_LEN)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid zstd frame or uncompressed length exceeds MAX_OBJECT_LEN",
        ));
    }

    let mut out = Vec::new();
    out.try_reserve_exact(expected_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    out.resize(expected_len, 0);

    let written = DECOMPRESSOR.with(|slot| -> io::Result<usize> {
        let mut guard = slot.borrow_mut();
        let decompressor = match guard.as_mut() {
            Some(d) => d,
            None => guard.insert(zstd::bulk::Decompressor::new()?),
        };
        decompressor.decompress_to_buffer(compressed, &mut out)
    })?;

    if written != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zstd decompressed length mismatch",
        ));
    }
    Ok(out)
}

/// Decompresses a Zstandard frame into an exact-size output buffer bounded by
/// `MAX_OBJECT_LEN`, mapping any framing, length, or corruption error to
/// [`KernelError::Integrity`].
pub(super) fn decompress_exact(
    id: &ObjectId,
    compressed: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>, KernelError> {
    decompress_exact_io(compressed, expected_len).map_err(|err| {
        if err.kind() == io::ErrorKind::OutOfMemory {
            KernelError::Io(err)
        } else {
            KernelError::Integrity(id.clone())
        }
    })
}

#[cfg(test)]
mod tests;
