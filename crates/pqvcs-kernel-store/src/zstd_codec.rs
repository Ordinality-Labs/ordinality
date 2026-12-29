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

thread_local! {
    static LOOSE_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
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

/// Compresses loose object bytes using the fast loose-object Zstd level.
pub(super) fn compress_loose(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_with_tls(&LOOSE_COMPRESSOR, LOOSE_ZSTD_LEVEL, false, data)
}

/// Compresses local metadata bytes using fast Zstd level 1 with an embedded
/// Zstandard content checksum so bit flips in compressed payloads fail closed.
pub(super) fn compress_fast_checksummed(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_with_tls(&CHECKSUMMED_FAST_COMPRESSOR, LOOSE_ZSTD_LEVEL, true, data)
}

/// Compresses packfile v3 base or delta bytes using a thread-local level-3 Zstd
/// compressor so parallel pack workers run without global mutex contention.
pub(super) fn compress_pack(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_with_tls(&PACK_COMPRESSOR, PACK_ZSTD_LEVEL, false, data)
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
