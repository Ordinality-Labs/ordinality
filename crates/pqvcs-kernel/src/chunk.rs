//! Content-defined chunking of large files with FastCDC (Requirement 4).
//!
//! Files of at least [`CHUNK_THRESHOLD`] bytes are split with the `fastcdc`
//! crate's `v2020` algorithm (gear seed 0) into [`Chunk`] objects, and a
//! [`FileManifest`] lists them. Smaller files are stored as one [`Blob`].
//! The file's Object_ID is the blob's or the manifest's (Requirement 4.5).
//!
//! Chunk boundaries are part of the format, so `fastcdc` is pinned exactly and
//! a golden vector (`vectors/chunking/`) pins the boundaries for a fixed input.

use std::io;

use fastcdc::v2020;

use crate::encoding::{Canonical, DomainTag};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::{
    check_object, decode_content_slice, encode_content, has_tag, Blob, Chunk, FileManifest,
    ObjectKind, CHUNK_HEADER_LEN,
};
use crate::store::{available_parallel_workers, ObjectStore};

#[doc(hidden)]
pub mod cdc;
#[doc(hidden)]
pub mod pipeline;
#[doc(hidden)]
pub mod reader;
#[doc(hidden)]
pub mod small_blob;

use cdc::{CdcConfig, ReaderCdc, SliceCdc};
use pipeline::{
    hash_chunk, peek_owned_chunks, peek_slice_chunks, prepare_encoded_chunk, run_pipelined_chunks,
    run_pipelined_owned_chunks_pooled, slice_chunk, store_chunks_serial, store_owned_chunks_serial,
    store_reader_chunks_serial,
};
pub use reader::{open_file, read_file_prefix, FileReader};
pub use small_blob::{read_blob_from_reader, read_small_file_blob, SmallFileBlob};

/// Maximum number of chunks processed in one parallel batch window.
#[doc(hidden)]
pub const MAX_BATCH_CHUNKS: usize = 64;

/// Soft byte cap per parallel batch window to keep peak memory bounded.
const MAX_BATCH_BYTES: u64 = 32 << 20;

/// Upper bound on the upfront reservation in [`read_file`] after the first
/// chunk resolves. Larger valid files grow via per-chunk `try_reserve`.
const INITIAL_READ_RESERVE_CAP: usize = 64 << 20;

/// Files of this many bytes or more are chunked (Requirement 4.1, 4.2).
pub const CHUNK_THRESHOLD: u64 = 1 << 20;

/// The chunker ID recorded in every File_Manifest this kernel writes.
pub const CHUNKER_ID: &str = "fastcdc-2020";

/// FastCDC parameters, recorded in every File_Manifest (Requirement 4.8).
///
/// A manifest read from storage may hold any values; [`validate`](Self::validate)
/// says whether this kernel can chunk with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkerParams {
    /// Minimum chunk size in bytes.
    pub min: u32,
    /// Average (target) chunk size in bytes.
    pub avg: u32,
    /// Maximum chunk size in bytes.
    pub max: u32,
    /// FastCDC normalization level, 0 to 3.
    pub normalization: u8,
}

impl Default for ChunkerParams {
    /// 64 KiB minimum, 256 KiB average, 1 MiB maximum, normalization level 1 (Requirement 4.1).
    fn default() -> Self {
        Self {
            min: 64 << 10,
            avg: 256 << 10,
            max: 1 << 20,
            normalization: 1,
        }
    }
}

impl ChunkerParams {
    /// Checks `min <= avg <= max`, the `fastcdc` v2020 limits for each size,
    /// that each size is even, and that the level is 0 to 3.
    pub fn validate(&self) -> Result<(), KernelError> {
        let in_range =
            |v: u32, lo: usize, hi: usize| usize::try_from(v).is_ok_and(|v| (lo..=hi).contains(&v));
        if !in_range(self.min, v2020::MINIMUM_MIN, v2020::MINIMUM_MAX) {
            return Err(KernelError::InvalidParams(
                "chunker min outside 64 B to 1 MiB",
            ));
        }
        if !in_range(self.avg, v2020::AVERAGE_MIN, v2020::AVERAGE_MAX) {
            return Err(KernelError::InvalidParams(
                "chunker avg outside 256 B to 4 MiB",
            ));
        }
        if !in_range(self.max, v2020::MAXIMUM_MIN, v2020::MAXIMUM_MAX) {
            return Err(KernelError::InvalidParams(
                "chunker max outside 1 KiB to 16 MiB",
            ));
        }
        if ![self.min, self.avg, self.max]
            .iter()
            .all(|v| v.is_multiple_of(2))
        {
            return Err(KernelError::InvalidParams("chunker sizes must be even"));
        }
        if !(self.min <= self.avg && self.avg <= self.max) {
            return Err(KernelError::InvalidParams(
                "chunker sizes must satisfy min <= avg <= max",
            ));
        }
        if self.normalization > 3 {
            return Err(KernelError::InvalidParams(
                "chunker normalization level must be 0 to 3",
            ));
        }
        Ok(())
    }
}

/// Encodes `content` as a [`Chunk`] without copying it into a `Chunk` first.
#[doc(hidden)]
pub fn encode_chunk(content: &[u8]) -> Result<Vec<u8>, KernelError> {
    encode_content(DomainTag::CHUNK, content)
}

/// Stores encoded bytes and checks the store named them with `alg`.
fn put_with(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    encoded: &[u8],
) -> Result<ObjectId, KernelError> {
    let id = store.put(encoded)?;
    if id.alg() == alg {
        Ok(id)
    } else {
        Err(KernelError::InvalidParams(
            "the store's hash algorithm differs from the one requested",
        ))
    }
}

/// Converts a pre-encoded [`ReaderCdc`] item into an owned encoded chunk buffer
/// and its unencoded payload length in bytes.
#[doc(hidden)]
pub fn map_reader_chunk(chunk_res: io::Result<Vec<u8>>) -> Result<(Vec<u8>, u64), KernelError> {
    let encoded = chunk_res.map_err(KernelError::Io)?;
    let payload_len = encoded
        .len()
        .checked_sub(CHUNK_HEADER_LEN)
        .ok_or(KernelError::InvalidParams("encoded chunk missing header"))?;
    let len = u64::try_from(payload_len)
        .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
    Ok((encoded, len))
}

/// Returns how many leading items fit in the next bounded batch window (at least 1 when non-empty).
fn next_window_len<T>(items: &[T], item_len: impl Fn(&T) -> u64) -> usize {
    let mut count: usize = 0;
    let mut bytes: u64 = 0;
    for item in items.iter().take(MAX_BATCH_CHUNKS) {
        let len = item_len(item);
        if count > 0 && bytes.saturating_add(len) > MAX_BATCH_BYTES {
            break;
        }
        bytes = bytes.saturating_add(len);
        count = count.saturating_add(1);
    }
    count
}

/// Stores a file and returns its Object_ID.
///
/// Under [`CHUNK_THRESHOLD`] bytes the file is one [`Blob`] (Requirement 4.2).
/// Otherwise it is split with FastCDC under `params` into [`Chunk`]s and a
/// [`FileManifest`] recording the chunker ID, `params` and each chunk's
/// Object_ID and length; the manifest's Object_ID is returned (Requirements
/// 4.1, 4.4, 4.5, 4.8). `params` are validated in both cases.
pub fn store_file(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    data: &[u8],
    params: &ChunkerParams,
) -> Result<ObjectId, KernelError> {
    params.validate()?;
    let total_length = u64::try_from(data.len())
        .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
    if total_length < CHUNK_THRESHOLD {
        return put_with(store, alg, &encode_content(Blob::TAG, data)?);
    }
    // validate() checked every size fits the crate's usize limits.
    let config = CdcConfig::from_params(params)?;
    let mut cdc = SliceCdc::new(data, config).map(|(off, len)| slice_chunk(data, off, len));
    let available = available_parallel_workers();
    let (peeked, worker_count) = peek_slice_chunks(&mut cdc, available)?;
    let write_batch = store.begin_write_batch();
    let target: &dyn ObjectStore = match write_batch.as_deref() {
        Some(batch) => batch,
        None => store,
    };
    let chunks = match peeked.as_slice() {
        [] => Vec::new(),
        [(content, len)] if *len == total_length => {
            let id = put_with(target, alg, &encode_chunk(content)?)?;
            vec![(id, *len)]
        }
        _ => {
            let iter = peeked.into_iter().map(Ok).chain(cdc);
            if worker_count <= 1 {
                store_chunks_serial(target, alg, iter)?
            } else {
                run_pipelined_chunks(target, alg, iter, worker_count, |_, content| {
                    hash_chunk(alg, content)
                })?
            }
        }
    };
    let manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params: *params,
        total_length,
        chunks,
    };
    let id = put_with(target, alg, &manifest.encode()?)?;
    if let Some(batch) = write_batch {
        batch.finish()?;
    }
    Ok(id)
}

/// Streams a file from `reader` into `store` and returns its Object_ID and
/// total byte length.
///
/// Buffers at least [`CHUNK_THRESHOLD`] (1 MiB) bytes directly in the chunker
/// buffer to decide between storing one [`Blob`] (for files strictly under
/// [`CHUNK_THRESHOLD`]) and streaming pre-encoded [`Chunk`] objects through
/// FastCDC followed by a [`FileManifest`]. Produces bit-identical chunk
/// boundaries, manifests, and Object_IDs as [`store_file`].
pub fn store_file_reader<R: io::Read>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    reader: R,
    params: &ChunkerParams,
) -> Result<(ObjectId, u64), KernelError> {
    store_file_reader_with_prefix(store, alg, Vec::new(), reader, params)
}

/// Streams a file from `prefix` followed by `reader` into `store` and returns
/// its Object_ID and total byte length.
///
/// Reuses `prefix` directly as the chunker buffer when non-empty (avoiding
/// `read_small_file_blob` re-reads and `io::Cursor::chain` copies), and still
/// falls back to storing a single [`Blob`] if the combined input ends below
/// [`CHUNK_THRESHOLD`].
pub fn store_file_reader_with_prefix<R: io::Read>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    prefix: Vec<u8>,
    reader: R,
    params: &ChunkerParams,
) -> Result<(ObjectId, u64), KernelError> {
    params.validate()?;
    let threshold = usize::try_from(CHUNK_THRESHOLD)
        .map_err(|_| KernelError::InvalidParams("chunk threshold exceeds usize"))?;
    let config = CdcConfig::from_params(params)?;
    let mut cdc = ReaderCdc::with_prefix_and_min_buffer(reader, config, prefix, threshold);
    cdc.fill_at_least(threshold)?;
    if cdc.buffered_len() < threshold {
        let content = cdc.buffered_slice();
        let len = u64::try_from(content.len())
            .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
        let encoded = encode_content(Blob::TAG, content)?;
        let id = put_with(store, alg, &encoded)?;
        return Ok((id, len));
    }
    let available = available_parallel_workers();
    let write_batch = store.begin_write_batch();
    let target: &dyn ObjectStore = match write_batch.as_deref() {
        Some(batch) => batch,
        None => store,
    };
    let chunks = if available <= 1 {
        store_reader_chunks_serial(target, alg, &mut cdc)?
    } else {
        let mut owned_cdc = (&mut cdc).map(map_reader_chunk);
        let (peeked, worker_count, hit_eof) =
            peek_owned_chunks(&mut owned_cdc, available, u64::from(params.max))?;
        if peeked.is_empty() {
            Vec::new()
        } else if peeked.len() == 1 && hit_eof {
            let mut iter = peeked.into_iter();
            let Some((first_encoded, first_len)) = iter.next() else {
                return Err(KernelError::InvalidParams("missing peeked chunk"));
            };
            let id = put_with(target, alg, &first_encoded)?;
            vec![(id, first_len)]
        } else if worker_count <= 1 {
            let iter = peeked
                .into_iter()
                .map(Ok)
                .chain((&mut cdc).map(map_reader_chunk));
            store_owned_chunks_serial(target, alg, iter)?
        } else {
            let mut peeked_iter = peeked.into_iter();
            run_pipelined_owned_chunks_pooled(
                target,
                alg,
                |take_buf| {
                    if let Some(item) = peeked_iter.next() {
                        return Some(Ok(item));
                    }
                    cdc.next_chunk_into(take_buf())
                        .transpose()
                        .map(map_reader_chunk)
                },
                worker_count,
                |_, encoded| Ok(prepare_encoded_chunk(alg, encoded)),
            )?
        }
    };
    let total_length = chunks.iter().try_fold(0u64, |acc, (_, len)| {
        acc.checked_add(*len).ok_or(KernelError::InvalidParams(
            "file longer than u64::MAX bytes",
        ))
    })?;
    let manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params: *params,
        total_length,
        chunks,
    };
    let id = put_with(target, alg, &manifest.encode()?)?;
    if let Some(batch) = write_batch {
        batch.finish()?;
    }
    Ok((id, total_length))
}

/// Checks the parts of a File_Manifest that need no chunk (Requirement 4.9),
/// so that one file has one manifest form a reader accepts:
///
/// - the chunker ID is [`CHUNKER_ID`] and the parameters pass
///   [`ChunkerParams::validate`];
/// - the total length is at least [`CHUNK_THRESHOLD`] (a smaller file is a blob);
/// - every chunk length is greater than zero;
/// - the chunk count is at most `floor(total_length / params.min) + 1`
///   (allowing one final FastCDC chunk shorter than `params.min`).
///
/// Any failure is [`KernelError::InvalidParams`]. The decoder accepts such
/// manifests, so stored objects keep decoding; reading refuses them.
///
/// shortcut: the boundaries are not re-derived with FastCDC, so a manifest
/// with valid parameters but other boundaries still reads (decisions log,
/// Dec 6, 2026); add a re-chunk in `read_file` if canonical boundaries become
/// required.
fn check_manifest(manifest: &FileManifest) -> Result<(), KernelError> {
    if manifest.chunker_id != CHUNKER_ID {
        return Err(KernelError::InvalidParams(
            "manifest names an unknown chunker",
        ));
    }
    manifest.params.validate()?;
    if manifest.total_length < CHUNK_THRESHOLD {
        return Err(KernelError::InvalidParams(
            "manifest for a file under 1 MiB, which must be a blob",
        ));
    }
    if manifest.chunks.iter().any(|(_, len)| *len == 0) {
        return Err(KernelError::InvalidParams("manifest lists an empty chunk"));
    }
    // One final FastCDC chunk may be shorter than the minimum.
    let max_chunks = manifest
        .total_length
        .div_euclid(u64::from(manifest.params.min))
        .saturating_add(1);
    if u64::try_from(manifest.chunks.len()).map_or(true, |n| n > max_chunks) {
        return Err(KernelError::InvalidParams(
            "too many chunks for file length",
        ));
    }
    Ok(())
}

/// Checks that every declared chunk length is at most `manifest.params.max`
/// and that the declared lengths sum to `manifest.total_length` without `u64`
/// overflow.
fn check_manifest_chunk_lengths(
    manifest: &FileManifest,
    mut on_error: impl FnMut(&'static str) -> KernelError,
) -> Result<(), KernelError> {
    let max = u64::from(manifest.params.max);
    let declared = manifest.chunks.iter().try_fold(0_u64, |total, (_, len)| {
        if *len > max {
            return Err(on_error("manifest lists a chunk longer than params.max"));
        }
        total
            .checked_add(*len)
            .ok_or_else(|| on_error("manifest chunk lengths overflow u64"))
    })?;
    if declared != manifest.total_length {
        return Err(on_error(
            "manifest chunk lengths do not sum to total_length",
        ));
    }
    Ok(())
}

/// Checks a decoded manifest's metadata and declared chunk lengths upfront
/// before any chunk is fetched.
fn validate_manifest_for_read(id: &ObjectId, manifest: &FileManifest) -> Result<(), KernelError> {
    check_manifest(manifest)?;
    let bad = || KernelError::Integrity(id.clone());
    check_manifest_chunk_lengths(manifest, |_| bad())
}

/// Decodes a `Blob` or `Chunk` without copying its payload, returning the
/// `(start, end)` byte offsets of the payload inside `encoded`.
fn content_bounds(encoded: &[u8], tag: DomainTag) -> Result<(usize, usize), KernelError> {
    let content = decode_content_slice(encoded, tag)?;
    let start = encoded
        .len()
        .checked_sub(content.len())
        .ok_or(KernelError::InvalidParams("decoded payload exceeds input"))?;
    Ok((start, encoded.len()))
}

fn read_manifest_file(
    store: &dyn ObjectStore,
    id: &ObjectId,
    manifest: &FileManifest,
) -> Result<Vec<u8>, KernelError> {
    validate_manifest_for_read(id, manifest)?;
    if manifest.total_length > isize::MAX as u64 {
        return Err(KernelError::InvalidParams("file cannot fit in memory"));
    }
    let bad = || KernelError::Integrity(id.clone());
    // Wait until the first chunk resolves and passes verification before reserving,
    // and bound the initial reservation so hostile manifests cannot trigger huge allocations.
    let mut out = Vec::new();
    let mut total: u64 = 0;
    let mut append_chunk = |encoded_chunk: &[u8], len: u64| -> Result<(), KernelError> {
        let content = decode_content_slice(encoded_chunk, Chunk::TAG)?;
        if u64::try_from(content.len()).ok() != Some(len) {
            return Err(bad());
        }
        total = total.checked_add(len).ok_or_else(bad)?;
        if total > manifest.total_length {
            return Err(bad());
        }
        if out.is_empty()
            && let Ok(target) = usize::try_from(manifest.total_length)
        {
            let _ = out.try_reserve_exact(target.min(INITIAL_READ_RESERVE_CAP));
        }
        out.try_reserve(content.len())
            .map_err(|_| KernelError::InvalidParams("file cannot fit in memory"))?;
        out.extend_from_slice(content);
        Ok(())
    };
    match manifest.chunks.as_slice() {
        [] => {}
        [(chunk_id, len)] => {
            let chunk_encoded = store.get(chunk_id)?;
            append_chunk(&chunk_encoded, *len)?;
        }
        mut remaining => {
            while !remaining.is_empty() {
                let take = next_window_len(remaining, |(_, len)| *len);
                let Some((window, rest)) = remaining.split_at_checked(take) else {
                    break;
                };
                remaining = rest;
                let ids: Vec<&ObjectId> = window.iter().map(|(cid, _)| cid).collect();
                let window_bytes = window_total_bytes(window);
                let fetched = store.get_batch_with_bytes(&ids, window_bytes)?;
                if fetched.len() != window.len() {
                    return Err(bad());
                }
                for ((_, len), encoded_chunk) in window.iter().zip(fetched) {
                    append_chunk(&encoded_chunk, *len)?;
                }
            }
        }
    }
    if total == manifest.total_length {
        Ok(out)
    } else {
        Err(bad())
    }
}

pub(super) fn window_total_bytes(window: &[(ObjectId, u64)]) -> usize {
    window.iter().fold(0usize, |acc, (_, len)| {
        acc.saturating_add(usize::try_from(*len).unwrap_or(usize::MAX))
    })
}

fn non_file_object_error(kind: ObjectKind) -> KernelError {
    match kind {
        ObjectKind::Chunk => KernelError::InvalidParams("object is a chunk, not a file"),
        ObjectKind::Tree | ObjectKind::Change | ObjectKind::View | ObjectKind::Conflict => {
            KernelError::InvalidParams("object is a history object, not a file")
        }
        ObjectKind::GitCommit | ObjectKind::GitSync | ObjectKind::GitLink => {
            KernelError::InvalidParams("object is a Git bridge object, not a file")
        }
        ObjectKind::AgentChangeWarrant => {
            KernelError::InvalidParams("object is a proof object, not a file")
        }
        ObjectKind::Blob | ObjectKind::FileManifest => {
            KernelError::InvalidParams("unexpected file object kind")
        }
    }
}

fn read_manifest_to_writer<W: io::Write>(
    store: &dyn ObjectStore,
    id: &ObjectId,
    manifest: &FileManifest,
    writer: &mut W,
) -> Result<u64, KernelError> {
    validate_manifest_for_read(id, manifest)?;
    let bad = || KernelError::Integrity(id.clone());
    let mut total: u64 = 0;
    let mut write_chunk = |encoded_chunk: &[u8], len: u64| -> Result<(), KernelError> {
        let content = decode_content_slice(encoded_chunk, Chunk::TAG)?;
        if u64::try_from(content.len()).ok() != Some(len) {
            return Err(bad());
        }
        total = total.checked_add(len).ok_or_else(bad)?;
        if total > manifest.total_length {
            return Err(bad());
        }
        writer.write_all(content)?;
        Ok(())
    };
    match manifest.chunks.as_slice() {
        [] => {}
        [(chunk_id, len)] => {
            let chunk_encoded = store.get(chunk_id)?;
            write_chunk(&chunk_encoded, *len)?;
        }
        mut remaining => {
            while !remaining.is_empty() {
                let take = next_window_len(remaining, |(_, len)| *len);
                let Some((window, rest)) = remaining.split_at_checked(take) else {
                    break;
                };
                remaining = rest;
                let ids: Vec<&ObjectId> = window.iter().map(|(cid, _)| cid).collect();
                let window_bytes = window_total_bytes(window);
                let fetched = store.get_batch_with_bytes(&ids, window_bytes)?;
                if fetched.len() != window.len() {
                    return Err(bad());
                }
                for ((_, len), encoded_chunk) in window.iter().zip(fetched) {
                    write_chunk(&encoded_chunk, *len)?;
                }
            }
        }
    }
    if total == manifest.total_length {
        Ok(total)
    } else {
        Err(bad())
    }
}

/// Returns the total byte length of a stored file (`Blob` or validated
/// `FileManifest`) without fetching any chunk payloads.
pub fn read_file_length(store: &dyn ObjectStore, id: &ObjectId) -> Result<u64, KernelError> {
    let encoded = store.get(id)?;
    let blob_len = |encoded: &[u8]| -> Result<u64, KernelError> {
        let content = decode_content_slice(encoded, Blob::TAG)?;
        u64::try_from(content.len())
            .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))
    };
    if has_tag(&encoded, Blob::TAG) {
        return blob_len(&encoded);
    }
    if has_tag(&encoded, FileManifest::TAG) {
        let manifest = FileManifest::decode(&encoded)?;
        validate_manifest_for_read(id, &manifest)?;
        return Ok(manifest.total_length);
    }
    match check_object(&encoded)? {
        ObjectKind::Blob => blob_len(&encoded),
        ObjectKind::FileManifest => {
            let manifest = FileManifest::decode(&encoded)?;
            validate_manifest_for_read(id, &manifest)?;
            Ok(manifest.total_length)
        }
        other => Err(non_file_object_error(other)),
    }
}

/// Streams a stored file's verified bytes directly into `writer` in bounded
/// parallel chunk windows, and returns the total number of bytes written.
pub fn read_file_to_writer<W: io::Write>(
    store: &dyn ObjectStore,
    id: &ObjectId,
    writer: &mut W,
) -> Result<u64, KernelError> {
    let encoded = store.get(id)?;
    let write_blob = |encoded: &[u8], writer: &mut W| -> Result<u64, KernelError> {
        let content = decode_content_slice(encoded, Blob::TAG)?;
        let total = u64::try_from(content.len())
            .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
        writer.write_all(content)?;
        Ok(total)
    };
    if has_tag(&encoded, Blob::TAG) {
        return write_blob(&encoded, writer);
    }
    if has_tag(&encoded, FileManifest::TAG) {
        let manifest = FileManifest::decode(&encoded)?;
        return read_manifest_to_writer(store, id, &manifest, writer);
    }
    match check_object(&encoded)? {
        ObjectKind::Blob => write_blob(&encoded, writer),
        ObjectKind::FileManifest => {
            let manifest = FileManifest::decode(&encoded)?;
            read_manifest_to_writer(store, id, &manifest, writer)
        }
        other => Err(non_file_object_error(other)),
    }
}

/// Reads a file stored by [`store_file`] and returns its bytes (Requirement 4.6).
///
/// A manifest is first checked as in [`check_manifest`] (Requirement 4.9),
/// before any chunk is fetched. Every object is verified against its
/// Object_ID as it is read. A manifest whose chunk lengths don't match the
/// chunks, or don't add up to its total length, is [`KernelError::Integrity`]
/// for the manifest.
pub fn read_file(store: &dyn ObjectStore, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
    let encoded = store.get(id)?;
    if has_tag(&encoded, Blob::TAG) {
        return Ok(Blob::decode(&encoded)?.content);
    }
    if has_tag(&encoded, FileManifest::TAG) {
        let manifest = FileManifest::decode(&encoded)?;
        return read_manifest_file(store, id, &manifest);
    }
    match check_object(&encoded)? {
        ObjectKind::Blob => Ok(Blob::decode(&encoded)?.content),
        ObjectKind::FileManifest => {
            let manifest = FileManifest::decode(&encoded)?;
            read_manifest_file(store, id, &manifest)
        }
        ObjectKind::Chunk => Err(KernelError::InvalidParams("object is a chunk, not a file")),
        ObjectKind::Tree | ObjectKind::Change | ObjectKind::View | ObjectKind::Conflict => Err(
            KernelError::InvalidParams("object is a history object, not a file"),
        ),
        ObjectKind::GitCommit | ObjectKind::GitSync | ObjectKind::GitLink => Err(
            KernelError::InvalidParams("object is a Git bridge object, not a file"),
        ),
        ObjectKind::AgentChangeWarrant => Err(KernelError::InvalidParams(
            "object is a proof object, not a file",
        )),
    }
}

/// Checks one fetched chunk against entry `index` of `manifest`, without the
/// other chunks (Requirement 4.7).
///
/// [`KernelError::Integrity`] (naming the expected chunk) if the bytes don't
/// hash to the entry's Object_ID or the content length differs from the
/// entry's length; [`KernelError::InvalidParams`] if `index` is out of range,
/// the manifest fails [`check_manifest`] (Requirement 4.9), or its declared
/// chunk lengths exceed `params.max` or fail to sum to `total_length`.
pub fn verify_chunk(
    manifest: &FileManifest,
    index: usize,
    chunk_encoded: &[u8],
) -> Result<(), KernelError> {
    check_manifest(manifest)?;
    check_manifest_chunk_lengths(manifest, KernelError::InvalidParams)?;
    let (id, len) = manifest
        .chunks
        .get(index)
        .ok_or(KernelError::InvalidParams("chunk index out of range"))?;
    if ObjectId::of_encoded(id.alg(), chunk_encoded) != *id {
        return Err(KernelError::Integrity(id.clone()));
    }
    let content = decode_content_slice(chunk_encoded, Chunk::TAG)?;
    if u64::try_from(content.len()).ok() == Some(*len) {
        Ok(())
    } else {
        Err(KernelError::Integrity(id.clone()))
    }
}
