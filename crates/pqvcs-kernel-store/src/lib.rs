//! `pqvcs-kernel-store`: filesystem loose-object and packfile v3 storage for
//! [`pqvcs_kernel::store::ObjectStore`].

// No panics on untrusted input (Requirement 14.2). Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[doc(hidden)]
pub mod fs;
#[doc(hidden)]
pub mod pack;
#[doc(hidden)]
pub mod pack_cache;
mod zstd_codec;

#[cfg(target_os = "linux")]
pub use fs::PublishedLooseBatch;
pub use fs::{
    decode_loose_object_bytes, decode_loose_sha384_bytes, decode_loose_sha384_hex,
    materialize_decoded_sha384_dir, BatchPackConfig, CleanupStats, FsStore, FsStoreBatch,
    LooseObjectStats, PackConsolidationSummary,
};
pub use pack::{PackFileInfo, PackIndexIssue, PackIndexIssueKind, PackSummary};
pub use pack_cache::PackIndexSnapshot;

use std::io;

/// Compresses bytes using the thread-local fast (level 1) Zstandard
/// compressor with an embedded frame content checksum.
#[doc(hidden)]
pub fn compress_zstd_fast(data: &[u8]) -> io::Result<Vec<u8>> {
    zstd_codec::compress_fast_checksummed(data)
}

/// Decompresses a Zstandard frame into an exact-size output buffer bounded by
/// [`pqvcs_kernel::store::MAX_OBJECT_LEN`], rejecting truncated frames,
/// trailing bytes, or length mismatches.
#[doc(hidden)]
pub fn decompress_zstd_exact(compressed: &[u8], expected_len: usize) -> io::Result<Vec<u8>> {
    zstd_codec::decompress_exact_io(compressed, expected_len)
}
