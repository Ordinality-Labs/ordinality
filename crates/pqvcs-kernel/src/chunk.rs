//! Content-defined chunking of large files with FastCDC (Requirement 4).
//!
//! Files of at least [`CHUNK_THRESHOLD`] bytes are split with the `fastcdc`
//! crate's `v2020` algorithm (gear seed 0) into [`Chunk`] objects, and a
//! [`FileManifest`] lists them. Smaller files are stored as one [`Blob`].
//! The file's Object_ID is the blob's or the manifest's (Requirement 4.5).
//!
//! Chunk boundaries are part of the format, so `fastcdc` is pinned exactly and
//! a golden vector (`vectors/chunking/`) pins the boundaries for a fixed input.

use std::fmt;
use std::io::{self, Read as _};

use fastcdc::v2020;

use crate::encoding::{Canonical, DomainTag};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::{
    check_object, decode_content_slice, encode_content, has_tag, Blob, Chunk, FileManifest,
    ObjectKind,
};
use crate::store::{available_parallel_workers, try_map_parallel, ObjectStore};

mod pipeline;

use pipeline::{prepare_chunk, run_pipelined_chunks, slice_chunk, store_chunks_serial};

/// Maximum number of chunks processed in one parallel batch window.
const MAX_BATCH_CHUNKS: usize = 64;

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

/// Computes `(value as f64).log2().round() as u32` with pure integer arithmetic
/// for any valid FastCDC average size in `v2020::AVERAGE_MIN..=v2020::AVERAGE_MAX`.
///
/// For `k = floor(log2(value))`, `log2(value) >= k + 0.5` iff
/// `value >= 2^(k + 0.5)` iff `value^2 >= 2^(2k + 1)`. Because `value <= 2^22`,
/// both `value^2` and `1u64 << (2k + 1)` fit within `u64`, and because
/// `sqrt(2)` is irrational there are no half-way ties.
fn rounded_log2(value: usize) -> Result<u32, KernelError> {
    let v = u64::try_from(value)
        .map_err(|_| KernelError::InvalidParams("chunker avg outside u64 range"))?;
    let k = v
        .checked_ilog2()
        .ok_or(KernelError::InvalidParams("chunker avg must be positive"))?;
    let v_sq = v
        .checked_mul(v)
        .ok_or(KernelError::InvalidParams("chunker avg square overflow"))?;
    let shift = k
        .checked_mul(2)
        .and_then(|two_k| two_k.checked_add(1))
        .ok_or(KernelError::InvalidParams(
            "chunker avg log2 shift overflow",
        ))?;
    let half_pow_sq = 1_u64
        .checked_shl(shift)
        .ok_or(KernelError::InvalidParams("chunker avg threshold overflow"))?;
    if v_sq >= half_pow_sq {
        k.checked_add(1)
            .ok_or(KernelError::InvalidParams("chunker avg log2 overflow"))
    } else {
        Ok(k)
    }
}

/// Selects the strict (`mask_s`) and relaxed (`mask_l`) masks from
/// [`v2020::MASKS`] without calling `f64::log2` (avoiding `libm.so.6`).
fn select_masks(avg_size: usize, normalization: u8) -> Result<(u64, u64), KernelError> {
    if normalization > 3 {
        return Err(KernelError::InvalidParams(
            "chunker normalization level must be 0 to 3",
        ));
    }
    let bits = rounded_log2(avg_size)?;
    let norm = u32::from(normalization);
    let strict_idx = bits
        .checked_add(norm)
        .and_then(|i| usize::try_from(i).ok())
        .ok_or(KernelError::InvalidParams(
            "chunker strict mask index overflow",
        ))?;
    let loose_idx = bits
        .checked_sub(norm)
        .and_then(|i| usize::try_from(i).ok())
        .ok_or(KernelError::InvalidParams(
            "chunker loose mask index underflow",
        ))?;
    let mask_s = *v2020::MASKS
        .get(strict_idx)
        .ok_or(KernelError::InvalidParams(
            "chunker strict mask out of range",
        ))?;
    let mask_l = *v2020::MASKS
        .get(loose_idx)
        .ok_or(KernelError::InvalidParams(
            "chunker loose mask out of range",
        ))?;
    Ok((mask_s, mask_l))
}

/// Precomputed integer FastCDC v2020 cut configuration.
#[derive(Clone, Copy)]
struct CdcConfig {
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    mask_s: u64,
    mask_l: u64,
    mask_s_ls: u64,
    mask_l_ls: u64,
}

impl CdcConfig {
    fn from_params(params: &ChunkerParams) -> Result<Self, KernelError> {
        let size =
            |v: u32| usize::try_from(v).map_err(|_| KernelError::InvalidParams("chunker size"));
        let min_size = size(params.min)?;
        let avg_size = size(params.avg)?;
        let max_size = size(params.max)?;
        let (mask_s, mask_l) = select_masks(avg_size, params.normalization)?;
        Ok(Self {
            min_size,
            avg_size,
            max_size,
            mask_s,
            mask_l,
            mask_s_ls: mask_s.wrapping_shl(1),
            mask_l_ls: mask_l.wrapping_shl(1),
        })
    }

    fn cut(&self, source: &[u8]) -> usize {
        let (_hash, length) = v2020::cut(
            source,
            self.min_size,
            self.avg_size,
            self.max_size,
            self.mask_s,
            self.mask_l,
            self.mask_s_ls,
            self.mask_l_ls,
        );
        length
    }
}

/// In-memory FastCDC v2020 iterator driven directly by [`v2020::cut`].
struct SliceCdc<'a> {
    source: &'a [u8],
    processed: usize,
    config: CdcConfig,
}

impl<'a> SliceCdc<'a> {
    fn new(source: &'a [u8], config: CdcConfig) -> Self {
        Self {
            source,
            processed: 0,
            config,
        }
    }
}

impl Iterator for SliceCdc<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        let remaining = self.source.get(self.processed..)?;
        if remaining.is_empty() {
            return None;
        }
        let length = self.config.cut(remaining);
        if length == 0 {
            return None;
        }
        let offset = self.processed;
        self.processed = self.processed.saturating_add(length);
        Some((offset, length))
    }
}

/// Streaming FastCDC v2020 chunker driven directly by [`v2020::cut`].
struct ReaderCdc<R: io::Read> {
    buffer: Vec<u8>,
    length: usize,
    source: R,
    eof: bool,
    config: CdcConfig,
}

impl<R: io::Read> ReaderCdc<R> {
    fn new(source: R, config: CdcConfig) -> Self {
        Self {
            buffer: vec![0_u8; config.max_size],
            length: 0,
            source,
            eof: false,
            config,
        }
    }

    fn fill_buffer(&mut self) -> io::Result<()> {
        while !self.eof && self.length < self.buffer.len() {
            let Some(dst) = self.buffer.get_mut(self.length..) else {
                break;
            };
            match self.source.read(dst) {
                Ok(0) => self.eof = true,
                Ok(n) => self.length = self.length.saturating_add(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.fill_buffer()?;
        if self.length == 0 {
            return Ok(None);
        }
        let window = self.buffer.get(..self.length).unwrap_or_default();
        let count = self.config.cut(window);
        if count == 0 {
            return Ok(None);
        }
        let chunk_slice = self
            .buffer
            .get(..count)
            .ok_or_else(|| io::Error::other("fastcdc cut exceeded buffered length"))?;
        let mut data = Vec::with_capacity(count);
        data.extend_from_slice(chunk_slice);
        self.buffer.copy_within(count..self.length, 0);
        self.length = self.length.saturating_sub(count);
        Ok(Some(data))
    }
}

/// Encodes `content` as a [`Chunk`] without copying it into a `Chunk` first.
fn encode_chunk(content: &[u8]) -> Result<Vec<u8>, KernelError> {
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

/// Stores a batch of encoded objects and checks the store named every object with `alg`.
fn put_batch_with(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    encoded: &[&[u8]],
) -> Result<Vec<ObjectId>, KernelError> {
    let ids = store.put_batch(encoded)?;
    if ids.len() != encoded.len() {
        return Err(KernelError::InvalidParams(
            "the store returned a different number of object IDs than requested",
        ));
    }
    if ids.iter().all(|id| id.alg() == alg) {
        Ok(ids)
    } else {
        Err(KernelError::InvalidParams(
            "the store's hash algorithm differs from the one requested",
        ))
    }
}

/// Flushes a bounded window of streamed chunk payloads to `store` and appends their
/// `(ObjectId, length)` entries to `chunks`.
fn flush_chunk_window(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    window: &mut Vec<(Vec<u8>, u64)>,
    chunks: &mut Vec<(ObjectId, u64)>,
) -> Result<(), KernelError> {
    match window.as_slice() {
        [] => return Ok(()),
        [(data, len)] => {
            let id = put_with(store, alg, &encode_chunk(data)?)?;
            chunks.push((id, *len));
        }
        items => {
            let encoded = try_map_parallel(items, |(data, _)| encode_chunk(data))?;
            let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
            let ids = put_batch_with(store, alg, &refs)?;
            for (id, (_, len)) in ids.into_iter().zip(items.iter()) {
                chunks.push((id, *len));
            }
        }
    }
    window.clear();
    Ok(())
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
    let mut cdc = SliceCdc::new(data, config);
    let chunks = if let Some((offset, length)) = cdc.next() {
        let first_slice = slice_chunk(data, offset, length)?;
        if offset == 0 && length == data.len() {
            let id = put_with(store, alg, &encode_chunk(first_slice.0)?)?;
            vec![(id, first_slice.1)]
        } else {
            let iter = std::iter::once(Ok(first_slice))
                .chain(cdc.map(|(off, len)| slice_chunk(data, off, len)));
            let available = available_parallel_workers();
            if available <= 1 {
                store_chunks_serial(store, alg, iter)?
            } else {
                let worker_count = available.saturating_sub(1).max(1);
                run_pipelined_chunks(store, alg, iter, worker_count, |_, content| {
                    prepare_chunk(alg, content)
                })?
            }
        }
    } else {
        Vec::new()
    };
    let manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params: *params,
        total_length,
        chunks,
    };
    put_with(store, alg, &manifest.encode()?)
}

/// Reads up to `limit` bytes from `reader` into a newly allocated buffer,
/// retrying on [`io::ErrorKind::Interrupted`] and handling short reads.
fn read_up_to<R: io::Read>(reader: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    const READ_STEP: usize = 64 << 10;
    let mut out = Vec::new();
    let mut scratch = [0u8; READ_STEP];
    while out.len() < limit {
        let remaining = limit.saturating_sub(out.len());
        let to_read = remaining.min(scratch.len());
        let Some(dst) = scratch.get_mut(..to_read) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(got) = dst.get(..n) {
                    if out.capacity() == out.len() {
                        let grow = remaining.min(READ_STEP);
                        out.reserve(grow.max(n));
                    }
                    out.extend_from_slice(got);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Streams a file from `reader` into `store` and returns its Object_ID and
/// total byte length.
///
/// Buffers at most [`CHUNK_THRESHOLD`] (1 MiB) bytes to decide between storing
/// one [`Blob`] (for files strictly under [`CHUNK_THRESHOLD`]) and streaming
/// [`Chunk`] objects through FastCDC followed by a [`FileManifest`].
/// Produces bit-identical chunk boundaries, manifests, and Object_IDs as
/// [`store_file`].
pub fn store_file_reader<R: io::Read>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    mut reader: R,
    params: &ChunkerParams,
) -> Result<(ObjectId, u64), KernelError> {
    params.validate()?;
    let threshold = usize::try_from(CHUNK_THRESHOLD)
        .map_err(|_| KernelError::InvalidParams("chunk threshold does not fit in usize"))?;
    let prefix = read_up_to(&mut reader, threshold)?;
    if prefix.len() < threshold {
        let total_length = u64::try_from(prefix.len())
            .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
        let id = put_with(store, alg, &encode_content(Blob::TAG, &prefix)?)?;
        return Ok((id, total_length));
    }
    let config = CdcConfig::from_params(params)?;
    let chained = io::Cursor::new(prefix).chain(reader);
    let mut cdc = ReaderCdc::new(chained, config);
    let mut chunks = Vec::new();
    let mut total_length: u64 = 0;
    let mut window: Vec<(Vec<u8>, u64)> = Vec::with_capacity(MAX_BATCH_CHUNKS);
    let mut window_bytes: u64 = 0;
    while let Some(chunk_data) = cdc.next_chunk()? {
        let len = u64::try_from(chunk_data.len())
            .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
        total_length = total_length
            .checked_add(len)
            .ok_or(KernelError::InvalidParams(
                "file longer than u64::MAX bytes",
            ))?;
        if !window.is_empty()
            && (window.len() >= MAX_BATCH_CHUNKS
                || window_bytes.saturating_add(len) > MAX_BATCH_BYTES)
        {
            flush_chunk_window(store, alg, &mut window, &mut chunks)?;
            window_bytes = 0;
        }
        window.push((chunk_data, len));
        window_bytes = window_bytes.saturating_add(len);
        if window.len() >= MAX_BATCH_CHUNKS {
            flush_chunk_window(store, alg, &mut window, &mut chunks)?;
            window_bytes = 0;
        }
    }
    flush_chunk_window(store, alg, &mut window, &mut chunks)?;
    let manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params: *params,
        total_length,
        chunks,
    };
    let id = put_with(store, alg, &manifest.encode()?)?;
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
        if out.is_empty() {
            if let Ok(target) = usize::try_from(manifest.total_length) {
                let _ = out.try_reserve_exact(target.min(INITIAL_READ_RESERVE_CAP));
            }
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
                let fetched = store.get_batch(&ids)?;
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

enum FileReaderState<'a> {
    Blob {
        encoded: Vec<u8>,
        end: usize,
        pos: usize,
    },
    Manifest {
        store: &'a dyn ObjectStore,
        manifest_id: ObjectId,
        manifest: FileManifest,
        next_chunk: usize,
        current_encoded: Vec<u8>,
        end: usize,
        pos: usize,
        bytes_read: u64,
    },
}

/// Streams a stored file's verified bytes one [`Blob`] or [`Chunk`] at a time.
///
/// Created by [`open_file`], which validates the [`FileManifest`] upfront with
/// [`check_manifest`] before any chunk is fetched. Each chunk is fetched,
/// hash-verified by the store, decoded, and length-checked on demand.
pub struct FileReader<'a> {
    total_length: u64,
    state: FileReaderState<'a>,
}

impl fmt::Debug for FileReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.state {
            FileReaderState::Blob { end, pos, .. } => f
                .debug_struct("FileReader")
                .field("kind", &"Blob")
                .field("total_length", &self.total_length)
                .field("remaining", &end.saturating_sub(*pos))
                .finish(),
            FileReaderState::Manifest {
                manifest_id,
                manifest,
                next_chunk,
                bytes_read,
                ..
            } => f
                .debug_struct("FileReader")
                .field("kind", &"FileManifest")
                .field("manifest_id", manifest_id)
                .field("total_length", &self.total_length)
                .field("next_chunk", next_chunk)
                .field("chunk_count", &manifest.chunks.len())
                .field("bytes_read", bytes_read)
                .finish(),
        }
    }
}

impl FileReader<'_> {
    /// Returns the total declared length of the file in bytes.
    pub fn total_length(&self) -> u64 {
        self.total_length
    }

    /// Ensures the internal buffer holds unread bytes (loading the next chunk
    /// if needed) and returns the remaining unread slice, or `&[]` at EOF.
    fn fill_current(&mut self) -> Result<&[u8], KernelError> {
        match &mut self.state {
            FileReaderState::Blob { encoded, end, pos } => {
                if *pos < *end {
                    Ok(encoded.get(*pos..*end).unwrap_or_default())
                } else {
                    Ok(&[])
                }
            }
            FileReaderState::Manifest {
                store,
                manifest_id,
                manifest,
                next_chunk,
                current_encoded,
                end,
                pos,
                bytes_read,
            } => {
                if *pos < *end {
                    return Ok(current_encoded.get(*pos..*end).unwrap_or_default());
                }
                let bad = || KernelError::Integrity(manifest_id.clone());
                let Some((chunk_id, expected_len)) = manifest.chunks.get(*next_chunk) else {
                    if *bytes_read == manifest.total_length {
                        return Ok(&[]);
                    }
                    return Err(bad());
                };
                let encoded = store.get(chunk_id)?;
                let (start, payload_end) = content_bounds(&encoded, Chunk::TAG)?;
                let content_len = payload_end.saturating_sub(start);
                if u64::try_from(content_len).ok() != Some(*expected_len) {
                    return Err(bad());
                }
                let new_total = bytes_read.checked_add(*expected_len).ok_or_else(bad)?;
                if new_total > manifest.total_length {
                    return Err(bad());
                }
                *bytes_read = new_total;
                *next_chunk = next_chunk.checked_add(1).ok_or_else(bad)?;
                *current_encoded = encoded;
                *pos = start;
                *end = payload_end;
                Ok(current_encoded.get(*pos..*end).unwrap_or_default())
            }
        }
    }

    /// Returns the next verified chunk's bytes (or the remaining unread bytes
    /// of the current chunk / blob), consuming it, or `Ok(None)` at EOF.
    pub fn next_chunk(&mut self) -> Result<Option<&[u8]>, KernelError> {
        if self.fill_current()?.is_empty() {
            return Ok(None);
        }
        match &mut self.state {
            FileReaderState::Blob { encoded, end, pos } => {
                let start = *pos;
                *pos = *end;
                Ok(encoded.get(start..*end))
            }
            FileReaderState::Manifest {
                current_encoded,
                end,
                pos,
                ..
            } => {
                let start = *pos;
                *pos = *end;
                Ok(current_encoded.get(start..*end))
            }
        }
    }
}

impl io::Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let available = self.fill_current().map_err(|err| match err {
            KernelError::Io(io_err) => io_err,
            other => io::Error::other(other),
        })?;
        if available.is_empty() {
            return Ok(0);
        }
        let n = available.len().min(buf.len());
        if let (Some(src), Some(dst)) = (available.get(..n), buf.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        match &mut self.state {
            FileReaderState::Blob { pos, .. } | FileReaderState::Manifest { pos, .. } => {
                *pos = pos.saturating_add(n);
            }
        }
        Ok(n)
    }
}

/// Opens a stored file for chunk-by-chunk streaming reads.
///
/// Validates a [`FileManifest`] upfront with [`check_manifest`] and declared
/// length checks before any chunk is fetched. Each chunk is fetched,
/// hash-verified, and decoded on demand as the caller reads from the returned
/// [`FileReader`].
pub fn open_file<'a>(
    store: &'a dyn ObjectStore,
    id: &ObjectId,
) -> Result<FileReader<'a>, KernelError> {
    let encoded = store.get(id)?;
    if has_tag(&encoded, Blob::TAG) {
        let (start, end) = content_bounds(&encoded, Blob::TAG)?;
        let total_length = u64::try_from(end.saturating_sub(start))
            .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
        return Ok(FileReader {
            total_length,
            state: FileReaderState::Blob {
                encoded,
                end,
                pos: start,
            },
        });
    }
    if has_tag(&encoded, FileManifest::TAG) {
        let manifest = FileManifest::decode(&encoded)?;
        validate_manifest_for_read(id, &manifest)?;
        let total_length = manifest.total_length;
        return Ok(FileReader {
            total_length,
            state: FileReaderState::Manifest {
                store,
                manifest_id: id.clone(),
                manifest,
                next_chunk: 0,
                current_encoded: Vec::new(),
                end: 0,
                pos: 0,
                bytes_read: 0,
            },
        });
    }
    match check_object(&encoded)? {
        ObjectKind::Blob => {
            let (start, end) = content_bounds(&encoded, Blob::TAG)?;
            let total_length = u64::try_from(end.saturating_sub(start))
                .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
            Ok(FileReader {
                total_length,
                state: FileReaderState::Blob {
                    encoded,
                    end,
                    pos: start,
                },
            })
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
        ObjectKind::FileManifest => {
            let manifest = FileManifest::decode(&encoded)?;
            validate_manifest_for_read(id, &manifest)?;
            let total_length = manifest.total_length;
            Ok(FileReader {
                total_length,
                state: FileReaderState::Manifest {
                    store,
                    manifest_id: id.clone(),
                    manifest,
                    next_chunk: 0,
                    current_encoded: Vec::new(),
                    end: 0,
                    pos: 0,
                    bytes_read: 0,
                },
            })
        }
    }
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
                let fetched = store.get_batch(&ids)?;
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

/// Reads at most `max_bytes` leading bytes of a stored file without fetching
/// chunks beyond the requested prefix.
pub fn read_file_prefix(
    store: &dyn ObjectStore,
    id: &ObjectId,
    max_bytes: usize,
) -> Result<Vec<u8>, KernelError> {
    let mut reader = open_file(store, id)?;
    if max_bytes == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    while out.len() < max_bytes {
        let Some(chunk) = reader.next_chunk()? else {
            break;
        };
        let need = max_bytes.saturating_sub(out.len());
        let take = chunk.len().min(need);
        if let Some(slice) = chunk.get(..take) {
            out.extend_from_slice(slice);
        }
    }
    Ok(out)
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

#[cfg(test)]
mod tests;
