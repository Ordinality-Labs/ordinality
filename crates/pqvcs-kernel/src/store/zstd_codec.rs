//! Bounded Zstandard compression and decompression helpers shared by loose
//! object storage and packfile v3 (`ORDPACK\x03`).

use std::cell::RefCell;
use std::io;

use crate::error::KernelError;
use crate::hash::ObjectId;
use crate::store::fs::MAX_OBJECT_LEN;

/// Fast Zstandard level for loose object writes (`FsStore::put` / `FsStoreBatch`).
const LOOSE_ZSTD_LEVEL: i32 = 1;

/// Balanced Zstandard level for packfile v3 (`ORDPACK\x03`) base objects and deltas.
const PACK_ZSTD_LEVEL: i32 = 3;

thread_local! {
    static LOOSE_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static PACK_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

fn compress_with_tls(
    cell: &'static std::thread::LocalKey<RefCell<Option<zstd::bulk::Compressor<'static>>>>,
    level: i32,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    cell.with(|slot| {
        let mut guard = slot.borrow_mut();
        let compressor = match guard.as_mut() {
            Some(c) => c,
            None => guard.insert(zstd::bulk::Compressor::new(level)?),
        };
        compressor.compress(data)
    })
}

/// Compresses loose object bytes using the fast loose-object Zstd level.
pub(super) fn compress_loose(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_with_tls(&LOOSE_COMPRESSOR, LOOSE_ZSTD_LEVEL, data)
}

/// Compresses packfile v3 base or delta bytes using the balanced pack Zstd level.
pub(super) fn compress_pack(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_with_tls(&PACK_COMPRESSOR, PACK_ZSTD_LEVEL, data)
}

/// Decompresses a Zstandard frame into an exact-size output buffer bounded by
/// `MAX_OBJECT_LEN`, mapping any framing, length, or corruption error to
/// [`KernelError::Integrity`].
pub(super) fn decompress_exact(
    id: &ObjectId,
    compressed: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>, KernelError> {
    if compressed.is_empty() || u64::try_from(expected_len).map_or(true, |len| len > MAX_OBJECT_LEN)
    {
        return Err(KernelError::Integrity(id.clone()));
    }

    let mut out = Vec::new();
    out.try_reserve_exact(expected_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    out.resize(expected_len, 0);

    let written = DECOMPRESSOR.with(|slot| -> Result<usize, KernelError> {
        let mut guard = slot.borrow_mut();
        let decompressor = match guard.as_mut() {
            Some(d) => d,
            None => guard.insert(
                zstd::bulk::Decompressor::new().map_err(|_| KernelError::Integrity(id.clone()))?,
            ),
        };
        decompressor
            .decompress_to_buffer(compressed, &mut out)
            .map_err(|_| KernelError::Integrity(id.clone()))
    })?;

    if written != expected_len {
        return Err(KernelError::Integrity(id.clone()));
    }
    Ok(out)
}
