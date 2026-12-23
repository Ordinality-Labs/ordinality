//! Content-defined chunking of large files with FastCDC (Requirement 4).
//!
//! Files of at least [`CHUNK_THRESHOLD`] bytes are split with the `fastcdc`
//! crate's `v2020` algorithm (gear seed 0) into [`Chunk`] objects, and a
//! [`FileManifest`] lists them. Smaller files are stored as one [`Blob`].
//! The file's Object_ID is the blob's or the manifest's (Requirement 4.5).
//!
//! Chunk boundaries are part of the format, so `fastcdc` is pinned exactly and
//! a golden vector (`vectors/chunking/`) pins the boundaries for a fixed input.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read as _};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use fastcdc::v2020::{self, FastCDC, Normalization, StreamCDC};

use crate::encoding::{Canonical, DomainTag};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::{
    check_object, decode_content_slice, encode_content, has_tag, Blob, Chunk, FileManifest,
    ObjectKind,
};
use crate::store::{available_parallel_workers, ObjectStore, PreparedObject};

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
        self.level().map(|_| ())
    }

    fn level(&self) -> Result<Normalization, KernelError> {
        match self.normalization {
            0 => Ok(Normalization::Level0),
            1 => Ok(Normalization::Level1),
            2 => Ok(Normalization::Level2),
            3 => Ok(Normalization::Level3),
            _ => Err(KernelError::InvalidParams(
                "chunker normalization level must be 0 to 3",
            )),
        }
    }
}

/// Encodes `content` as a [`Chunk`] without copying it into a `Chunk` first.
fn encode_chunk(content: &[u8]) -> Result<Vec<u8>, KernelError> {
    encode_content(DomainTag::CHUNK, content)
}

/// Encodes and hashes `content` as a validated [`PreparedObject`] chunk.
fn prepare_chunk(alg: HashAlgorithm, content: &[u8]) -> Result<PreparedObject, KernelError> {
    let bytes = encode_chunk(content)?;
    let id = ObjectId::of_encoded(alg, &bytes);
    Ok(PreparedObject::new_validated(id, bytes))
}

/// Extracts a checked slice and length for one FastCDC chunk.
fn slice_chunk(data: &[u8], offset: usize, length: usize) -> Result<(&[u8], u64), KernelError> {
    let end = offset
        .checked_add(length)
        .ok_or(KernelError::InvalidParams("chunk past end of file"))?;
    let content = data
        .get(offset..end)
        .ok_or(KernelError::InvalidParams("chunk past end of file"))?;
    let len = u64::try_from(length)
        .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
    Ok((content, len))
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

/// Stores a batch of prepared objects and checks the store named every object with `alg`.
fn put_prepared_batch_with(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    objects: Vec<PreparedObject>,
) -> Result<Vec<ObjectId>, KernelError> {
    let expected = objects.len();
    let ids = store.put_prepared_batch(objects)?;
    if ids.len() != expected {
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

/// Accumulates prepared chunks into bounded windows and flushes them on the calling thread.
struct PreparedWindowBatcher<'a> {
    store: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    window_objects: Vec<PreparedObject>,
    window_lens: Vec<u64>,
    window_bytes: u64,
    chunks: Vec<(ObjectId, u64)>,
}

impl<'a> PreparedWindowBatcher<'a> {
    fn new(store: &'a dyn ObjectStore, alg: HashAlgorithm) -> Self {
        Self {
            store,
            alg,
            window_objects: Vec::with_capacity(MAX_BATCH_CHUNKS),
            window_lens: Vec::with_capacity(MAX_BATCH_CHUNKS),
            window_bytes: 0,
            chunks: Vec::new(),
        }
    }

    fn flush(&mut self) -> Result<(), KernelError> {
        if self.window_objects.is_empty() {
            return Ok(());
        }
        let objects = std::mem::replace(
            &mut self.window_objects,
            Vec::with_capacity(MAX_BATCH_CHUNKS),
        );
        let ids = put_prepared_batch_with(self.store, self.alg, objects)?;
        for (id, len) in ids.into_iter().zip(self.window_lens.drain(..)) {
            self.chunks.push((id, len));
        }
        self.window_bytes = 0;
        Ok(())
    }

    fn push(&mut self, prepared: PreparedObject, len: u64) -> Result<(), KernelError> {
        if !self.window_objects.is_empty()
            && (self.window_objects.len() >= MAX_BATCH_CHUNKS
                || self.window_bytes.saturating_add(len) > MAX_BATCH_BYTES)
        {
            self.flush()?;
        }
        self.window_objects.push(prepared);
        self.window_lens.push(len);
        self.window_bytes = self.window_bytes.saturating_add(len);
        if self.window_objects.len() >= MAX_BATCH_CHUNKS {
            self.flush()?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<(ObjectId, u64)>, KernelError> {
        self.flush()?;
        Ok(self.chunks)
    }
}

/// Encodes, hashes, and stores chunks serially without spawning any threads.
fn store_chunks_serial<'a>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    chunks_iter: impl Iterator<Item = Result<(&'a [u8], u64), KernelError>>,
) -> Result<Vec<(ObjectId, u64)>, KernelError> {
    let mut batcher = PreparedWindowBatcher::new(store, alg);
    for chunk_res in chunks_iter {
        let (content, len) = chunk_res?;
        let prepared = prepare_chunk(alg, content)?;
        batcher.push(prepared, len)?;
    }
    batcher.finish()
}

/// Overlaps chunk production with parallel chunk preparation in one worker scope
/// and flushes contiguous bounded windows to `store` on the calling thread.
fn run_pipelined_chunks<'a, I, F>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    mut chunks_iter: I,
    worker_count: usize,
    prepare_fn: F,
) -> Result<Vec<(ObjectId, u64)>, KernelError>
where
    I: Iterator<Item = Result<(&'a [u8], u64), KernelError>> + Send,
    F: Fn(usize, &'a [u8]) -> Result<PreparedObject, KernelError> + Sync,
{
    let work_bound = worker_count.saturating_mul(2).max(4);
    let (work_tx, work_rx) = mpsc::sync_channel::<(usize, &'a [u8], u64)>(work_bound);
    let (result_tx, result_rx) =
        mpsc::sync_channel::<(usize, Result<(PreparedObject, u64), KernelError>)>(MAX_BATCH_CHUNKS);
    let work_rx = Arc::new(Mutex::new(work_rx));
    let cancel = AtomicBool::new(false);
    let first_err_idx = AtomicUsize::new(usize::MAX);

    let mut batcher = PreparedWindowBatcher::new(store, alg);
    let mut pending: BTreeMap<usize, Result<(PreparedObject, u64), KernelError>> = BTreeMap::new();
    let mut next_index: usize = 0;
    let mut consumer_err: Option<KernelError> = None;

    let panicked = std::thread::scope(|scope| {
        let producer_result_tx = result_tx.clone();
        let producer_cancel = &cancel;
        let producer_first_err = &first_err_idx;
        let producer_handle = scope.spawn(move || {
            let mut idx: usize = 0;
            loop {
                if producer_cancel.load(Ordering::Relaxed)
                    || idx >= producer_first_err.load(Ordering::Relaxed)
                {
                    break;
                }
                let Some(chunk_res) = chunks_iter.next() else {
                    break;
                };
                match chunk_res {
                    Ok((content, len)) => {
                        if work_tx.send((idx, content, len)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        producer_first_err.fetch_min(idx, Ordering::Relaxed);
                        let _ = producer_result_tx.send((idx, Err(err)));
                        break;
                    }
                }
                match idx.checked_add(1) {
                    Some(next) => idx = next,
                    None => {
                        producer_first_err.fetch_min(idx, Ordering::Relaxed);
                        let _ = producer_result_tx.send((
                            idx,
                            Err(KernelError::InvalidParams("too many chunks in file")),
                        ));
                        break;
                    }
                }
            }
        });

        let mut worker_handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let worker_rx = Arc::clone(&work_rx);
            let worker_tx = result_tx.clone();
            let worker_cancel = &cancel;
            let worker_first_err = &first_err_idx;
            let prepare_ref = &prepare_fn;
            worker_handles.push(scope.spawn(move || loop {
                if worker_cancel.load(Ordering::Relaxed) {
                    break;
                }
                let item = {
                    let Ok(rx) = worker_rx.lock() else {
                        break;
                    };
                    rx.recv()
                };
                let Ok((idx, content, len)) = item else {
                    break;
                };
                if worker_cancel.load(Ordering::Relaxed)
                    || idx >= worker_first_err.load(Ordering::Relaxed)
                {
                    break;
                }
                let res = match prepare_ref(idx, content) {
                    Ok(prepared) => Ok((prepared, len)),
                    Err(err) => {
                        worker_first_err.fetch_min(idx, Ordering::Relaxed);
                        Err(err)
                    }
                };
                if worker_tx.send((idx, res)).is_err() {
                    break;
                }
            }));
        }

        // Drop the calling thread's clones so closing channels never deadlocks.
        drop(work_rx);
        drop(result_tx);

        'recv: while let Ok((idx, res)) = result_rx.recv() {
            pending.insert(idx, res);
            while let Some(item_res) = pending.remove(&next_index) {
                next_index = next_index.saturating_add(1);
                match item_res {
                    Ok((prepared, len)) => {
                        if let Err(err) = batcher.push(prepared, len) {
                            consumer_err = Some(err);
                            cancel.store(true, Ordering::Relaxed);
                            break 'recv;
                        }
                    }
                    Err(err) => {
                        consumer_err = Some(err);
                        cancel.store(true, Ordering::Relaxed);
                        break 'recv;
                    }
                }
            }
        }

        // Drop receiver before joining so any blocked worker wakes immediately.
        drop(result_rx);

        let mut any_panic = producer_handle.join().is_err();
        for handle in worker_handles {
            if handle.join().is_err() {
                any_panic = true;
            }
        }
        any_panic
    });

    if let Some(err) = consumer_err {
        return Err(err);
    }
    if panicked {
        return Err(KernelError::Io(io::Error::other(
            "parallel worker thread panicked",
        )));
    }
    if !pending.is_empty() {
        return Err(KernelError::Io(io::Error::other(
            "missing parallel worker output",
        )));
    }
    batcher.finish()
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
    let level = params.level()?;
    let total_length = u64::try_from(data.len())
        .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
    if total_length < CHUNK_THRESHOLD {
        return put_with(store, alg, &encode_content(Blob::TAG, data)?);
    }
    // validate() checked every size fits the crate's usize limits.
    let size = |v: u32| usize::try_from(v).map_err(|_| KernelError::InvalidParams("chunker size"));
    let mut cdc = FastCDC::with_level(
        data,
        size(params.min)?,
        size(params.avg)?,
        size(params.max)?,
        level,
    );
    let chunks = if let Some(first) = cdc.next() {
        let first_slice = slice_chunk(data, first.offset, first.length)?;
        if first.offset == 0 && first.length == data.len() {
            let id = put_with(store, alg, &encode_chunk(first_slice.0)?)?;
            vec![(id, first_slice.1)]
        } else {
            let iter = std::iter::once(Ok(first_slice))
                .chain(cdc.map(|c| slice_chunk(data, c.offset, c.length)));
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
    let mut scratch = [0u8; 8192];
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

/// Retries `io::Read::read` when the underlying reader returns `Interrupted`,
/// since `fastcdc::v2020::StreamCDC` surfaces `EINTR` as an I/O error.
struct RetryInterrupted<R>(R);

impl<R: io::Read> io::Read for RetryInterrupted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
}

/// Streams a file from `reader` into `store` and returns its Object_ID and
/// total byte length.
///
/// Buffers at most [`CHUNK_THRESHOLD`] (1 MiB) bytes to decide between storing
/// one [`Blob`] (for files strictly under [`CHUNK_THRESHOLD`]) and streaming
/// [`Chunk`] objects through [`StreamCDC`] followed by a [`FileManifest`].
/// Produces bit-identical chunk boundaries, manifests, and Object_IDs as
/// [`store_file`].
pub fn store_file_reader<R: io::Read>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    mut reader: R,
    params: &ChunkerParams,
) -> Result<(ObjectId, u64), KernelError> {
    params.validate()?;
    let level = params.level()?;
    let threshold = usize::try_from(CHUNK_THRESHOLD)
        .map_err(|_| KernelError::InvalidParams("chunk threshold does not fit in usize"))?;
    let prefix = read_up_to(&mut reader, threshold)?;
    if prefix.len() < threshold {
        let total_length = u64::try_from(prefix.len())
            .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
        let id = put_with(store, alg, &encode_content(Blob::TAG, &prefix)?)?;
        return Ok((id, total_length));
    }
    let size = |v: u32| usize::try_from(v).map_err(|_| KernelError::InvalidParams("chunker size"));
    let chained = io::Cursor::new(prefix).chain(RetryInterrupted(reader));
    let cdc = StreamCDC::with_level(
        chained,
        size(params.min)?,
        size(params.avg)?,
        size(params.max)?,
        level,
    );
    let mut chunks = Vec::new();
    let mut total_length: u64 = 0;
    for chunk_res in cdc {
        let c = chunk_res.map_err(|e| KernelError::Io(io::Error::from(e)))?;
        let id = put_with(store, alg, &encode_chunk(&c.data)?)?;
        let len = u64::try_from(c.length)
            .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
        total_length = total_length
            .checked_add(len)
            .ok_or(KernelError::InvalidParams(
                "file longer than u64::MAX bytes",
            ))?;
        chunks.push((id, len));
    }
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

/// Streams a stored file's verified bytes directly into `writer`, one chunk at
/// a time, and returns the total number of bytes written.
pub fn read_file_to_writer<W: io::Write>(
    store: &dyn ObjectStore,
    id: &ObjectId,
    writer: &mut W,
) -> Result<u64, KernelError> {
    let mut reader = open_file(store, id)?;
    let mut total: u64 = 0;
    while let Some(chunk) = reader.next_chunk()? {
        writer.write_all(chunk)?;
        let len = u64::try_from(chunk.len())
            .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
        total = total
            .checked_add(len)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    }
    Ok(total)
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
