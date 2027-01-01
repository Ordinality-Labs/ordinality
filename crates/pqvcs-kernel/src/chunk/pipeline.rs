//! Pipelined chunk hashing, preparation, and bounded window batching for
//! [`super::store_file`] and [`super::store_file_reader`].

use std::collections::HashSet;
use std::io;

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::{chunk_header, CHUNK_HEADER_LEN};
use crate::store::{ObjectStore, PreparedObject, StoreBatchPool};

use super::cdc::{OwnedChunkWindow, ReaderCdc};
use super::{encode_chunk, MAX_BATCH_BYTES, MAX_BATCH_CHUNKS};

/// Computes the canonical chunk [`ObjectId`] directly from `content` without
/// allocating or copying the payload.
#[doc(hidden)]
pub fn hash_chunk(alg: HashAlgorithm, content: &[u8]) -> Result<ObjectId, KernelError> {
    let header = chunk_header(content.len())?;
    Ok(ObjectId::of_encoded_slices(alg, &[&header, content]))
}

/// Encodes and hashes `content` as a validated [`PreparedObject`] chunk.
#[doc(hidden)]
pub fn prepare_chunk(alg: HashAlgorithm, content: &[u8]) -> Result<PreparedObject, KernelError> {
    let bytes = encode_chunk(content)?;
    let id = ObjectId::of_encoded(alg, &bytes);
    Ok(PreparedObject::new_validated(id, bytes))
}

/// Hashes an already-encoded [`Chunk`](crate::object::Chunk) buffer in place
/// without reallocating or copying its bytes.
#[doc(hidden)]
pub fn prepare_encoded_chunk(alg: HashAlgorithm, encoded: Vec<u8>) -> PreparedObject {
    let id = ObjectId::of_encoded(alg, &encoded);
    PreparedObject::new_validated(id, encoded)
}

/// Extracts a checked slice and length for one FastCDC chunk.
#[doc(hidden)]
pub fn slice_chunk(data: &[u8], offset: usize, length: usize) -> Result<(&[u8], u64), KernelError> {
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

/// Stores a batch of prepared objects, reclaiming cleared payload buffers when
/// supported, and checks the store named every object with `alg`.
fn put_prepared_batch_reclaim_with(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    objects: Vec<PreparedObject>,
) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
    let expected = objects.len();
    let (ids, reclaimed) = store.put_prepared_batch_reclaim(objects)?;
    if ids.len() != expected {
        return Err(KernelError::InvalidParams(
            "the store returned a different number of object IDs than requested",
        ));
    }
    if ids.iter().all(|id| id.alg() == alg) {
        Ok((ids, reclaimed))
    } else {
        Err(KernelError::InvalidParams(
            "the store's hash algorithm differs from the one requested",
        ))
    }
}

/// Soft byte cap for [`PreparedWindowBatcher`] before flushing a batch to
/// the backing [`ObjectStore`] so streaming large files stays memory-bounded.
const PREPARED_WINDOW_MAX_BYTES: u64 = 8 << 20;

/// Maximum number of recycled chunk buffers retained on the calling thread.
const MAX_RECYCLED_BUFFERS: usize = MAX_BATCH_CHUNKS;

/// Maximum capacity of a single recycled chunk buffer (4 MiB + header slack)
/// so one oversized chunk does not pin excess memory.
const MAX_RECYCLED_BUFFER_CAP: usize = (4 << 20) + 64;

/// Maximum aggregate capacity retained in [`ChunkBufferPool`].
const MAX_RECYCLED_POOL_BYTES: usize = 16 << 20;

/// Calling-thread-only bounded pool of cleared chunk encoding buffers.
#[derive(Default)]
struct ChunkBufferPool {
    buffers: Vec<Vec<u8>>,
    total_capacity: usize,
}

impl ChunkBufferPool {
    fn take(&mut self) -> Vec<u8> {
        match self.buffers.pop() {
            Some(mut buf) => {
                self.total_capacity = self.total_capacity.saturating_sub(buf.capacity());
                buf.clear();
                buf
            }
            None => Vec::new(),
        }
    }

    fn recycle(&mut self, mut buf: Vec<u8>) {
        let cap = buf.capacity();
        if cap == 0
            || cap > MAX_RECYCLED_BUFFER_CAP
            || self.buffers.len() >= MAX_RECYCLED_BUFFERS
            || self.total_capacity.saturating_add(cap) > MAX_RECYCLED_POOL_BYTES
        {
            return;
        }
        buf.clear();
        self.total_capacity = self.total_capacity.saturating_add(cap);
        self.buffers.push(buf);
    }

    fn recycle_all(&mut self, buffers: Vec<Vec<u8>>) {
        for buf in buffers {
            self.recycle(buf);
        }
    }
}

/// Deduplicates hashed chunks against the store and current window before
/// encoding, then flushes bounded windows on the calling thread.
struct PreparedWindowBatcher<'a> {
    store: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    window_objects: Vec<PreparedObject>,
    window_seen: HashSet<ObjectId>,
    window_bytes: u64,
    chunks: Vec<(ObjectId, u64)>,
    pool: ChunkBufferPool,
}

impl<'a> PreparedWindowBatcher<'a> {
    fn new(store: &'a dyn ObjectStore, alg: HashAlgorithm) -> Self {
        Self {
            store,
            alg,
            window_objects: Vec::with_capacity(MAX_BATCH_CHUNKS),
            window_seen: HashSet::with_capacity(MAX_BATCH_CHUNKS),
            window_bytes: 0,
            chunks: Vec::new(),
            pool: ChunkBufferPool::default(),
        }
    }

    fn take_buffer(&mut self) -> Vec<u8> {
        self.pool.take()
    }

    fn flush(&mut self) -> Result<(), KernelError> {
        if self.window_objects.is_empty() {
            return Ok(());
        }
        let objects = std::mem::replace(
            &mut self.window_objects,
            Vec::with_capacity(MAX_BATCH_CHUNKS),
        );
        let (_ids, reclaimed) = put_prepared_batch_reclaim_with(self.store, self.alg, objects)?;
        self.pool.recycle_all(reclaimed);
        self.window_seen.clear();
        self.window_bytes = 0;
        Ok(())
    }

    fn push(&mut self, id: ObjectId, content: &[u8], len: u64) -> Result<(), KernelError> {
        self.push_inner(id, content, len, true)
    }

    fn push_deferred(&mut self, id: ObjectId, content: &[u8], len: u64) -> Result<(), KernelError> {
        self.push_inner(id, content, len, false)
    }

    fn push_inner(
        &mut self,
        id: ObjectId,
        content: &[u8],
        len: u64,
        auto_flush: bool,
    ) -> Result<(), KernelError> {
        let duplicate = self.window_seen.contains(&id) || self.store.contains(&id)?;
        if !duplicate {
            let over_count = self.window_objects.len() >= MAX_BATCH_CHUNKS;
            let over_bytes =
                auto_flush && self.window_bytes.saturating_add(len) > PREPARED_WINDOW_MAX_BYTES;
            if !self.window_objects.is_empty() && (over_count || over_bytes) {
                self.flush()?;
            }
            let header = chunk_header(content.len())?;
            let needed = CHUNK_HEADER_LEN.saturating_add(content.len());
            let mut bytes = self.pool.take();
            if bytes.capacity() == 0 {
                bytes.reserve_exact(needed);
            } else {
                bytes.reserve(needed);
            }
            bytes.extend_from_slice(&header);
            bytes.extend_from_slice(content);
            self.window_seen.insert(id.clone());
            self.window_objects
                .push(PreparedObject::new_validated(id.clone(), bytes));
            self.window_bytes = self.window_bytes.saturating_add(len);
        }
        self.chunks.push((id, len));
        if auto_flush && self.window_objects.len() >= MAX_BATCH_CHUNKS {
            self.flush()?;
        }
        Ok(())
    }

    fn push_prepared(&mut self, prepared: PreparedObject, len: u64) -> Result<(), KernelError> {
        let duplicate =
            self.window_seen.contains(prepared.id()) || self.store.contains(prepared.id())?;
        let id = if duplicate {
            let (id, bytes) = prepared.into_parts();
            self.pool.recycle(bytes);
            id
        } else {
            let id = prepared.id().clone();
            if !self.window_objects.is_empty()
                && (self.window_objects.len() >= MAX_BATCH_CHUNKS
                    || self.window_bytes.saturating_add(len) > PREPARED_WINDOW_MAX_BYTES)
            {
                self.flush()?;
            }
            self.window_seen.insert(id.clone());
            self.window_objects.push(prepared);
            self.window_bytes = self.window_bytes.saturating_add(len);
            id
        };
        self.chunks.push((id, len));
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

/// Streams chunks from `cdc` serially on the calling thread by hashing
/// borrowed slices via [`hash_chunk`], avoiding duplicate chunk allocations
/// while preserving direct `put` for single-chunk manifests.
pub(super) fn store_reader_chunks_serial<R: io::Read>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    cdc: &mut ReaderCdc<R>,
) -> Result<Vec<(ObjectId, u64)>, KernelError> {
    let buffered_before = cdc.buffered_len();
    let Some(first_slice) = cdc.next_chunk_slice()? else {
        return Ok(Vec::new());
    };
    let first_len = u64::try_from(first_slice.len())
        .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
    let mut batcher = PreparedWindowBatcher::new(store, alg);
    if first_slice.len() < buffered_before {
        let first_id = hash_chunk(alg, first_slice)?;
        batcher.push(first_id, first_slice, first_len)?;
    } else {
        let first_encoded = encode_chunk(first_slice)?;
        match cdc.next_chunk_slice()? {
            None => {
                let id = store.put(&first_encoded)?;
                if id.alg() != alg {
                    return Err(KernelError::InvalidParams(
                        "the store's hash algorithm differs from the one requested",
                    ));
                }
                return Ok(vec![(id, first_len)]);
            }
            Some(second_slice) => {
                let second_len = u64::try_from(second_slice.len())
                    .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
                let second_id = hash_chunk(alg, second_slice)?;
                let first_prepared = prepare_encoded_chunk(alg, first_encoded);
                batcher.push_prepared(first_prepared, first_len)?;
                batcher.push(second_id, second_slice, second_len)?;
            }
        }
    }
    while let Some(slice) = cdc.next_chunk_slice()? {
        let len = u64::try_from(slice.len())
            .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
        let id = hash_chunk(alg, slice)?;
        batcher.push(id, slice, len)?;
    }
    batcher.finish()
}

/// Streams chunks from `cdc` in bounded double-buffered windows, overlapping
/// parallel SHA-384 hashing of window `N` on [`StoreBatchPool::global`] with
/// reading/FastCDC cutting of window `N+1` and flushing window `N-1` through
/// [`PreparedWindowBatcher`] while preserving direct `put` for single-chunk
/// manifests and falling back to serial execution when `worker_count <= 1`.
pub(super) fn store_reader_chunks_parallel<R: io::Read>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    cdc: &mut ReaderCdc<R>,
    worker_count: usize,
) -> Result<Vec<(ObjectId, u64)>, KernelError> {
    if worker_count <= 1 {
        return store_reader_chunks_serial(store, alg, cdc);
    }

    let mut batcher = PreparedWindowBatcher::new(store, alg);
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(MAX_BATCH_CHUNKS);
    let mut is_first_window = true;

    let first_window = loop {
        if !cdc.prepare_window(MAX_BATCH_CHUNKS, PREPARED_WINDOW_MAX_BYTES, &mut ranges)? {
            return batcher.finish();
        }
        if is_first_window {
            is_first_window = false;
            if let &[(offset, length)] = ranges.as_slice() {
                let (content, len) = slice_chunk(cdc.active_slice(), offset, length)?;
                if cdc.is_at_eof() {
                    let encoded = encode_chunk(content)?;
                    let id = store.put(&encoded)?;
                    if id.alg() != alg {
                        return Err(KernelError::InvalidParams(
                            "the store's hash algorithm differs from the one requested",
                        ));
                    }
                    return Ok(vec![(id, len)]);
                }
                if cdc.buffered_len() == 0 {
                    let first_encoded = encode_chunk(content)?;
                    cdc.fill_at_least(1)?;
                    if cdc.buffered_len() == 0 {
                        let id = store.put(&first_encoded)?;
                        if id.alg() != alg {
                            return Err(KernelError::InvalidParams(
                                "the store's hash algorithm differs from the one requested",
                            ));
                        }
                        return Ok(vec![(id, len)]);
                    }
                    let first_prepared = prepare_encoded_chunk(alg, first_encoded);
                    batcher.push_prepared(first_prepared, len)?;
                    continue;
                }
            }
        }

        // Single-window stream already at EOF: hash directly without allocating
        // a second window buffer.
        if cdc.is_at_eof() {
            let buf = cdc.active_slice();
            let window_bytes = ranges
                .iter()
                .fold(0usize, |acc, &(_, len)| acc.saturating_add(len));
            let hashed = StoreBatchPool::global().try_map_slice_with_bytes(
                &ranges,
                window_bytes,
                |&(offset, length)| {
                    let (content, len) = slice_chunk(buf, offset, length)?;
                    let id = hash_chunk(alg, content)?;
                    Ok((id, content, len))
                },
            )?;
            for (id, content, len) in hashed {
                batcher.push(id, content, len)?;
            }
            return batcher.finish();
        }

        let second_buf = cdc.take_second_window_buffer();
        break cdc.take_prepared_window(std::mem::take(&mut ranges), second_buf);
    };

    let submit_window = |window: OwnedChunkWindow| {
        let len = window.ranges.len();
        let window_bytes = window
            .ranges
            .iter()
            .fold(0usize, |acc, &(_, l)| acc.saturating_add(l));
        StoreBatchPool::global().submit_owned(window, len, window_bytes, move |win, idx| {
            let &(offset, length) = win.ranges.get(idx).ok_or(KernelError::InvalidParams(
                "chunk range index out of bounds",
            ))?;
            let (content, _) = slice_chunk(&win.buffer, offset, length)?;
            hash_chunk(alg, content)
        })
    };

    let mut in_flight = Some(submit_window(first_window));
    let mut next_ranges: Vec<(usize, usize)> = Vec::with_capacity(MAX_BATCH_CHUNKS);

    while let Some(handle) = in_flight.take() {
        // Overlap reading and FastCDC cutting of window N+1 on the calling
        // thread with background SHA-384 hashing of window N. If reading fails,
        // `handle` drops and cancels/joins background workers before returning.
        let has_next = cdc.prepare_window(
            MAX_BATCH_CHUNKS,
            PREPARED_WINDOW_MAX_BYTES,
            &mut next_ranges,
        )?;

        let (prev_window, prev_ids) = handle.finish()?;
        for (id, &(offset, length)) in prev_ids.into_iter().zip(&prev_window.ranges) {
            let (content, len) = slice_chunk(&prev_window.buffer, offset, length)?;
            batcher.push_deferred(id, content, len)?;
        }

        let OwnedChunkWindow {
            buffer: prev_buf,
            ranges: prev_ranges,
        } = prev_window;

        if has_next {
            let next_window = cdc
                .take_prepared_window(std::mem::replace(&mut next_ranges, prev_ranges), prev_buf);
            in_flight = Some(submit_window(next_window));
        } else {
            cdc.recycle_window_buffer(prev_buf);
            next_ranges = prev_ranges;
        }

        // Flush window N to the object store while background workers hash
        // window N+1. If flushing fails, `in_flight` drops and cancels/joins
        // background workers cleanly before returning.
        batcher.flush()?;
    }

    batcher.finish()
}

/// Hashes, deduplicates, encodes, and stores chunks serially without spawning any threads.
#[doc(hidden)]
pub fn store_chunks_serial<'a>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    chunks_iter: impl Iterator<Item = Result<(&'a [u8], u64), KernelError>>,
) -> Result<Vec<(ObjectId, u64)>, KernelError> {
    let mut batcher = PreparedWindowBatcher::new(store, alg);
    for chunk_res in chunks_iter {
        let (content, len) = chunk_res?;
        let id = hash_chunk(alg, content)?;
        batcher.push(id, content, len)?;
    }
    batcher.finish()
}

/// Hashes, deduplicates, and stores owned pre-encoded chunks serially without
/// spawning any threads or reallocating chunk buffers.
#[doc(hidden)]
pub fn store_owned_chunks_serial(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    chunks_iter: impl Iterator<Item = Result<(Vec<u8>, u64), KernelError>>,
) -> Result<Vec<(ObjectId, u64)>, KernelError> {
    let mut batcher = PreparedWindowBatcher::new(store, alg);
    for chunk_res in chunks_iter {
        let (encoded, len) = chunk_res?;
        let prepared = prepare_encoded_chunk(alg, encoded);
        batcher.push_prepared(prepared, len)?;
    }
    batcher.finish()
}

type SliceChunk<'a> = (&'a [u8], u64);
type OwnedChunk = (Vec<u8>, u64);

/// Peeks up to `available.max(1)` slice chunks from `iter` before spawning
/// worker threads, clamping `worker_count` to the actual chunk count on EOF.
#[doc(hidden)]
pub fn peek_slice_chunks<'a, I>(
    iter: &mut I,
    available: usize,
) -> Result<(Vec<SliceChunk<'a>>, usize), KernelError>
where
    I: Iterator<Item = Result<SliceChunk<'a>, KernelError>>,
{
    let limit = available.max(1);
    let mut peeked = Vec::with_capacity(limit);
    for item in iter.by_ref().take(limit) {
        peeked.push(item?);
    }
    let worker_count = peeked.len().min(available);
    Ok((peeked, worker_count))
}

/// Peeks up to `available.max(2)` owned chunks from `iter` while keeping total
/// peeked bytes within `MAX_BATCH_BYTES`, clamping `worker_count` to the
/// peeked chunk count and reporting whether EOF was reached during the peek.
#[doc(hidden)]
pub fn peek_owned_chunks<I>(
    iter: &mut I,
    available: usize,
    max_chunk_bytes: u64,
) -> Result<(Vec<OwnedChunk>, usize, bool), KernelError>
where
    I: Iterator<Item = Result<OwnedChunk, KernelError>>,
{
    let limit = available.max(2);
    let mut peeked = Vec::with_capacity(limit);
    let mut peeked_bytes: u64 = 0;
    let mut hit_eof = false;

    while peeked.len() < limit {
        if !peeked.is_empty() && peeked_bytes.saturating_add(max_chunk_bytes) > MAX_BATCH_BYTES {
            break;
        }
        match iter.next() {
            Some(item) => {
                let (data, len) = item?;
                peeked_bytes = peeked_bytes.saturating_add(len);
                peeked.push((data, len));
            }
            None => {
                hit_eof = true;
                break;
            }
        }
    }

    let worker_count = peeked.len().min(available);
    Ok((peeked, worker_count, hit_eof))
}

/// Collects up to `MAX_BATCH_CHUNKS` / `PREPARED_WINDOW_MAX_BYTES` borrowed
/// slice chunks into `window`, returning accumulated bytes and any iterator error.
fn fill_slice_window<'a, I>(
    chunks_iter: &mut I,
    next_idx: &mut usize,
    window: &mut Vec<(usize, &'a [u8], u64)>,
) -> (u64, Option<KernelError>)
where
    I: Iterator<Item = Result<(&'a [u8], u64), KernelError>>,
{
    window.clear();
    let mut window_bytes: u64 = 0;
    while window.len() < MAX_BATCH_CHUNKS {
        if !window.is_empty() && window_bytes >= PREPARED_WINDOW_MAX_BYTES {
            break;
        }
        let Some(chunk_res) = chunks_iter.next() else {
            break;
        };
        let idx = *next_idx;
        let Some(next) = next_idx.checked_add(1) else {
            return (
                window_bytes,
                Some(KernelError::InvalidParams("too many chunks in file")),
            );
        };
        *next_idx = next;
        match chunk_res {
            Ok((content, len)) => {
                window_bytes = window_bytes.saturating_add(len);
                window.push((idx, content, len));
            }
            Err(err) => return (window_bytes, Some(err)),
        }
    }
    (window_bytes, None)
}

/// Collects bounded chunk windows on the calling thread, hashes each window in
/// parallel on [`StoreBatchPool::global`] while overlapping FastCDC cutting of
/// window `N+1` and flushing of window `N-1`, and writes contiguous
/// deduplicated windows to `store` on the calling thread.
///
/// Keeping both `chunks_iter` and `PreparedWindowBatcher` on the calling thread
/// preserves support for `!Sync` stores while eliminating per-file OS thread
/// spawns and keeping peak memory bounded to two small metadata windows.
#[doc(hidden)]
pub fn run_pipelined_chunks<'a, I, F>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    mut chunks_iter: I,
    worker_count: usize,
    hash_fn: F,
) -> Result<Vec<(ObjectId, u64)>, KernelError>
where
    I: Iterator<Item = Result<(&'a [u8], u64), KernelError>>,
    F: Fn(usize, &'a [u8]) -> Result<ObjectId, KernelError> + Sync,
{
    let mut batcher = PreparedWindowBatcher::new(store, alg);
    let mut window: Vec<(usize, &'a [u8], u64)> = Vec::with_capacity(MAX_BATCH_CHUNKS);
    let mut next_idx: usize = 0;

    let mut flush_sync = |win: &[(usize, &'a [u8], u64)],
                          bytes: usize,
                          iter_err: Option<KernelError>|
     -> Result<(), KernelError> {
        let hashed = StoreBatchPool::global().try_map_slice_with_bytes(
            win,
            bytes,
            |&(idx, content, len)| Ok((hash_fn(idx, content)?, content, len)),
        )?;
        if let Some(err) = iter_err {
            return Err(err);
        }
        for (id, content, len) in hashed {
            batcher.push(id, content, len)?;
        }
        batcher.flush()
    };

    if worker_count <= 1 {
        loop {
            let (_, iter_err) = fill_slice_window(&mut chunks_iter, &mut next_idx, &mut window);
            if window.is_empty() {
                return iter_err.map_or_else(|| batcher.finish(), Err);
            }
            flush_sync(&window, 0, iter_err)?;
        }
    }

    let (first_bytes, first_err) = fill_slice_window(&mut chunks_iter, &mut next_idx, &mut window);
    if window.is_empty() {
        return first_err.map_or_else(|| batcher.finish(), Err);
    }

    // Single-window fast path: avoid scoped async dispatch overhead on small files.
    if first_err.is_some()
        || (window.len() < MAX_BATCH_CHUNKS && first_bytes < PREPARED_WINDOW_MAX_BYTES)
    {
        flush_sync(
            &window,
            usize::try_from(first_bytes).unwrap_or(usize::MAX),
            first_err,
        )?;
        return batcher.finish();
    }

    let hash_ref = &hash_fn;
    StoreBatchPool::global().scope(|scope| -> Result<Vec<(ObjectId, u64)>, KernelError> {
        let submit_window = |win: Vec<(usize, &'a [u8], u64)>, bytes: u64| {
            let len = win.len();
            let dispatch_bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
            scope.submit(win, len, dispatch_bytes, move |items, idx| {
                let &(chunk_idx, content, _) = items.get(idx).ok_or(KernelError::InvalidParams(
                    "chunk window index out of bounds",
                ))?;
                hash_ref(chunk_idx, content)
            })
        };

        let mut in_flight = Some(submit_window(window, first_bytes));
        let mut next_window: Vec<(usize, &'a [u8], u64)> = Vec::with_capacity(MAX_BATCH_CHUNKS);
        let mut pending_iter_err: Option<KernelError> = None;

        while let Some(handle) = in_flight.take() {
            // Overlap FastCDC cutting of window N+1 with hashing of window N.
            let (next_bytes, next_err) = if pending_iter_err.is_none() {
                fill_slice_window(&mut chunks_iter, &mut next_idx, &mut next_window)
            } else {
                next_window.clear();
                (0, None)
            };
            if let Some(err) = next_err {
                pending_iter_err = Some(err);
            }

            // Finish window N before checking any iterator error from window N+1
            // so lower-index worker errors always take precedence.
            let (prev_window, prev_ids) = handle.finish()?;
            for (id, &(_, content, len)) in prev_ids.into_iter().zip(&prev_window) {
                batcher.push_deferred(id, content, len)?;
            }

            if !next_window.is_empty() {
                let to_submit = std::mem::replace(&mut next_window, prev_window);
                in_flight = Some(submit_window(to_submit, next_bytes));
            } else {
                next_window = prev_window;
                if let Some(err) = pending_iter_err.take() {
                    return Err(err);
                }
            }

            // Flush window N while background workers hash window N+1.
            batcher.flush()?;
        }

        pending_iter_err.map_or_else(|| batcher.finish(), Err)
    })
}

/// Collects bounded windows of owned pre-encoded chunks on the calling thread,
/// prepares each window in parallel on [`StoreBatchPool::global`], and flushes
/// contiguous deduplicated windows to `store` on the calling thread.
///
/// Keeping both `chunks_iter` and `PreparedWindowBatcher` on the calling thread
/// preserves support for `!Send` readers and `!Sync` stores while moving each
/// owned chunk buffer directly into `prepare_fn` without copying and without
/// spawning per-file OS threads.
#[doc(hidden)]
pub fn run_pipelined_owned_chunks<I, F>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    mut chunks_iter: I,
    worker_count: usize,
    prepare_fn: F,
) -> Result<Vec<(ObjectId, u64)>, KernelError>
where
    I: Iterator<Item = Result<(Vec<u8>, u64), KernelError>>,
    F: Fn(usize, Vec<u8>) -> Result<PreparedObject, KernelError> + Sync,
{
    run_pipelined_owned_chunks_pooled(
        store,
        alg,
        |_take_buf| chunks_iter.next(),
        worker_count,
        prepare_fn,
    )
}

/// Pooled variant of [`run_pipelined_owned_chunks`] that lets the calling-thread
/// producer reuse cleared chunk buffers recycled from duplicate and flushed writes.
pub(super) fn run_pipelined_owned_chunks_pooled<N, F>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    mut next_chunk: N,
    worker_count: usize,
    prepare_fn: F,
) -> Result<Vec<(ObjectId, u64)>, KernelError>
where
    N: FnMut(&mut dyn FnMut() -> Vec<u8>) -> Option<Result<(Vec<u8>, u64), KernelError>>,
    F: Fn(usize, Vec<u8>) -> Result<PreparedObject, KernelError> + Sync,
{
    let mut batcher = PreparedWindowBatcher::new(store, alg);
    let mut window: Vec<(usize, Vec<u8>, u64)> = Vec::with_capacity(MAX_BATCH_CHUNKS);
    let mut next_idx: usize = 0;

    loop {
        window.clear();
        let mut window_bytes: u64 = 0;
        let mut iter_err: Option<KernelError> = None;

        while window.len() < MAX_BATCH_CHUNKS {
            if !window.is_empty() && window_bytes >= PREPARED_WINDOW_MAX_BYTES {
                break;
            }
            let Some(chunk_res) = next_chunk(&mut || batcher.take_buffer()) else {
                break;
            };
            let idx = next_idx;
            match next_idx.checked_add(1) {
                Some(next) => next_idx = next,
                None => {
                    iter_err = Some(KernelError::InvalidParams("too many chunks in file"));
                    break;
                }
            }
            match chunk_res {
                Ok((encoded, len)) => {
                    window_bytes = window_bytes.saturating_add(len);
                    window.push((idx, encoded, len));
                }
                Err(err) => {
                    iter_err = Some(err);
                    break;
                }
            }
        }

        if !window.is_empty() {
            let dispatch_bytes = if worker_count <= 1 {
                0
            } else {
                usize::try_from(window_bytes).unwrap_or(usize::MAX)
            };
            let prepared_window = StoreBatchPool::global().try_map_slice_mut_with_bytes(
                &mut window,
                dispatch_bytes,
                |(idx, encoded_slot, len)| {
                    let encoded = std::mem::take(encoded_slot);
                    let prepared = prepare_fn(*idx, encoded)?;
                    Ok((prepared, *len))
                },
            )?;
            if let Some(err) = iter_err {
                return Err(err);
            }
            for (prepared, len) in prepared_window {
                batcher.push_prepared(prepared, len)?;
            }
            batcher.flush()?;
        } else if let Some(err) = iter_err {
            return Err(err);
        } else {
            break;
        }
    }

    batcher.finish()
}
