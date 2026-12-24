//! Single-buffer pre-prefixed [`Blob`] readers for small files and
//! `SymlinkAsFile` targets.

use std::io::{self, Read as _};

use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::object::{
    content_header_len, finish_pre_prefixed_content, pre_prefixed_content_buf, Blob,
};

use super::{CHUNK_THRESHOLD, INITIAL_READ_RESERVE_CAP};

/// Result of reading a file directly into a single pre-prefixed [`Blob`]
/// buffer below [`CHUNK_THRESHOLD`].
#[derive(Debug, PartialEq, Eq)]
pub enum SmallFileBlob {
    /// The file was strictly under [`CHUNK_THRESHOLD`] bytes and is already
    /// canonically encoded as a [`Blob`] ready for [`crate::store::ObjectStore::put`]
    /// or [`crate::store::ObjectStore::put_batch`].
    Blob {
        /// Canonical encoded [`Blob`] bytes (`DomainTag::BLOB`, NUL, 4-byte BE length, payload).
        encoded: Vec<u8>,
        /// Unencoded payload length in bytes.
        len: u64,
    },
    /// The file reached at least [`CHUNK_THRESHOLD`] bytes during reading.
    /// Contains the exact leading [`CHUNK_THRESHOLD`] bytes already read.
    ReachedThreshold {
        /// Leading [`CHUNK_THRESHOLD`] payload bytes already read from the reader.
        prefix: Vec<u8>,
    },
}

/// Reads at most [`CHUNK_THRESHOLD`] bytes from `reader` directly into a
/// single pre-prefixed canonical [`Blob`] buffer without an intermediate
/// `BufReader` or second payload copy.
///
/// When the input is strictly shorter than [`CHUNK_THRESHOLD`], the 4-byte
/// length prefix is finalized in place and [`SmallFileBlob::Blob`] is
/// returned. When the input reaches [`CHUNK_THRESHOLD`], the canonical header
/// is removed and [`SmallFileBlob::ReachedThreshold`] is returned with the
/// exact leading bytes already read so callers can chain them with the
/// remaining reader into [`super::store_file_reader`].
pub fn read_small_file_blob<R: io::Read>(
    reader: &mut R,
    size_hint: u64,
) -> io::Result<SmallFileBlob> {
    let threshold = usize::try_from(CHUNK_THRESHOLD).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "chunk threshold exceeds usize")
    })?;
    let header_len = content_header_len(Blob::TAG);
    let capped_hint = usize::try_from(size_hint)
        .unwrap_or(threshold)
        .min(threshold);
    let mut buf = pre_prefixed_content_buf(Blob::TAG, capped_hint)?;
    reader
        .by_ref()
        .take(CHUNK_THRESHOLD)
        .read_to_end(&mut buf)?;
    let payload_len = buf.len().saturating_sub(header_len);
    if payload_len < threshold {
        let len = finish_pre_prefixed_content(&mut buf, Blob::TAG).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "blob payload exceeds u32::MAX")
        })?;
        Ok(SmallFileBlob::Blob { encoded: buf, len })
    } else {
        buf.drain(..header_len);
        Ok(SmallFileBlob::ReachedThreshold { prefix: buf })
    }
}

/// Reads all bytes from `reader` directly into a single pre-prefixed canonical
/// [`Blob`] buffer without chunking.
///
/// Used for `SymlinkAsFile` targets, which are always stored as a single
/// [`Blob`] regardless of size.
pub fn read_blob_from_reader<R: io::Read>(
    reader: &mut R,
    size_hint: u64,
) -> Result<(Vec<u8>, u64), KernelError> {
    let capped_hint = usize::try_from(size_hint)
        .unwrap_or(INITIAL_READ_RESERVE_CAP)
        .min(INITIAL_READ_RESERVE_CAP);
    let mut buf = pre_prefixed_content_buf(Blob::TAG, capped_hint)?;
    reader.read_to_end(&mut buf)?;
    let len = finish_pre_prefixed_content(&mut buf, Blob::TAG)?;
    Ok((buf, len))
}
