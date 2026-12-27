//! Pipelined chunk hashing, preparation, and bounded window batching for
//! [`super::store_file`] and [`super::store_file_reader`].

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::{chunk_header, CHUNK_HEADER_LEN};
use crate::store::{ObjectStore, PreparedObject};

use super::cdc::ReaderCdc;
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
        let duplicate = self.window_seen.contains(&id) || self.store.contains(&id)?;
        if !duplicate {
            if !self.window_objects.is_empty()
                && (self.window_objects.len() >= MAX_BATCH_CHUNKS
                    || self.window_bytes.saturating_add(len) > PREPARED_WINDOW_MAX_BYTES)
            {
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
        if self.window_objects.len() >= MAX_BATCH_CHUNKS {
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
type HashedSliceResult<'a> = Result<(ObjectId, &'a [u8], u64), KernelError>;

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

/// Sets `cancel` if a worker thread unwinds via panic so the calling thread stops
/// pulling new chunks and other workers exit promptly.
struct PanicCancelGuard<'a> {
    cancel: &'a AtomicBool,
    armed: bool,
}

impl Drop for PanicCancelGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.store(true, Ordering::Relaxed);
        }
    }
}

/// Overlaps chunk slicing on the calling thread with parallel chunk hashing in
/// one worker scope and flushes contiguous bounded windows to `store` on the
/// calling thread.
///
/// Keeping both `chunks_iter` and `PreparedWindowBatcher` on the calling thread
/// preserves support for `!Sync` stores while letting FastCDC cutting, worker
/// SHA-384 hashing, and store staging overlap across bounded in-flight chunks.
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
    let worker_count = worker_count.max(1);
    let max_in_flight = worker_count.saturating_mul(2).max(4);
    let (work_tx, work_rx) = mpsc::sync_channel::<(usize, &'a [u8], u64)>(max_in_flight);
    let (result_tx, result_rx) =
        mpsc::sync_channel::<(usize, HashedSliceResult<'a>)>(max_in_flight);
    let work_rx = Arc::new(Mutex::new(work_rx));
    let cancel = AtomicBool::new(false);
    let first_err_idx = AtomicUsize::new(usize::MAX);

    let mut batcher = PreparedWindowBatcher::new(store, alg);
    let mut pending: BTreeMap<usize, HashedSliceResult<'a>> = BTreeMap::new();
    let mut next_index: usize = 0;
    let mut consumer_err: Option<KernelError> = None;

    let panicked = std::thread::scope(|scope| {
        let mut worker_handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let worker_rx = Arc::clone(&work_rx);
            let worker_tx = result_tx.clone();
            let worker_cancel = &cancel;
            let worker_first_err = &first_err_idx;
            let hash_ref = &hash_fn;
            worker_handles.push(scope.spawn(move || {
                let mut guard = PanicCancelGuard {
                    cancel: worker_cancel,
                    armed: true,
                };
                loop {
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
                    let res = match hash_ref(idx, content) {
                        Ok(id) => Ok((id, content, len)),
                        Err(err) => {
                            worker_first_err.fetch_min(idx, Ordering::Relaxed);
                            Err(err)
                        }
                    };
                    if worker_tx.send((idx, res)).is_err() {
                        break;
                    }
                }
                guard.armed = false;
            }));
        }

        // Drop the calling thread's clones so closing channels never deadlocks.
        drop(work_rx);
        drop(result_tx);

        let mut in_flight: usize = 0;
        let mut idx: usize = 0;
        let mut work_tx = Some(work_tx);

        let drain_ready = |pending: &mut BTreeMap<usize, HashedSliceResult<'a>>,
                           next_index: &mut usize,
                           batcher: &mut PreparedWindowBatcher<'_>,
                           consumer_err: &mut Option<KernelError>|
         -> bool {
            while let Some(item_res) = pending.remove(next_index) {
                *next_index = next_index.saturating_add(1);
                match item_res {
                    Ok((id, content, len)) => {
                        if let Err(err) = batcher.push(id, content, len) {
                            *consumer_err = Some(err);
                            cancel.store(true, Ordering::Relaxed);
                            return false;
                        }
                    }
                    Err(err) => {
                        *consumer_err = Some(err);
                        cancel.store(true, Ordering::Relaxed);
                        return false;
                    }
                }
            }
            true
        };

        'produce: loop {
            // Drain ready worker results before pulling the next chunk.
            loop {
                match result_rx.try_recv() {
                    Ok((res_idx, res)) => {
                        in_flight = in_flight.saturating_sub(1);
                        pending.insert(res_idx, res);
                        if !drain_ready(
                            &mut pending,
                            &mut next_index,
                            &mut batcher,
                            &mut consumer_err,
                        ) {
                            break 'produce;
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => break 'produce,
                }
            }

            if cancel.load(Ordering::Relaxed) || idx >= first_err_idx.load(Ordering::Relaxed) {
                break;
            }

            // Block for at least one result when in-flight reaches the bound.
            if in_flight >= max_in_flight {
                match result_rx.recv() {
                    Ok((res_idx, res)) => {
                        in_flight = in_flight.saturating_sub(1);
                        pending.insert(res_idx, res);
                        if !drain_ready(
                            &mut pending,
                            &mut next_index,
                            &mut batcher,
                            &mut consumer_err,
                        ) {
                            break 'produce;
                        }
                    }
                    Err(_) => break 'produce,
                }
                if cancel.load(Ordering::Relaxed) || idx >= first_err_idx.load(Ordering::Relaxed) {
                    break;
                }
            }

            let Some(chunk_res) = chunks_iter.next() else {
                break;
            };
            match chunk_res {
                Ok((content, len)) => {
                    let Some(tx) = work_tx.as_ref() else {
                        break;
                    };
                    if tx.send((idx, content, len)).is_err() {
                        break;
                    }
                    in_flight = in_flight.saturating_add(1);
                }
                Err(err) => {
                    first_err_idx.fetch_min(idx, Ordering::Relaxed);
                    pending.insert(idx, Err(err));
                    break;
                }
            }
            match idx.checked_add(1) {
                Some(next) => idx = next,
                None => {
                    first_err_idx.fetch_min(idx, Ordering::Relaxed);
                    pending.insert(
                        idx,
                        Err(KernelError::InvalidParams("too many chunks in file")),
                    );
                    break;
                }
            }
        }

        // Close work_tx so workers finish queued items and exit.
        drop(work_tx.take());

        // Drain any already-pending items and wait for remaining in-flight outputs.
        if consumer_err.is_none()
            && !cancel.load(Ordering::Relaxed)
            && drain_ready(
                &mut pending,
                &mut next_index,
                &mut batcher,
                &mut consumer_err,
            )
        {
            while let Ok((res_idx, res)) = result_rx.recv() {
                in_flight = in_flight.saturating_sub(1);
                pending.insert(res_idx, res);
                if !drain_ready(
                    &mut pending,
                    &mut next_index,
                    &mut batcher,
                    &mut consumer_err,
                ) {
                    break;
                }
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
            }
        }

        // Drop receiver before joining so any blocked worker wakes immediately.
        drop(result_rx);

        let mut any_panic = false;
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

/// Overlaps owned chunk production on the calling thread with parallel chunk
/// preparation in one worker scope and flushes contiguous bounded windows to
/// `store` on the calling thread.
///
/// Keeping both `chunks_iter` and `PreparedWindowBatcher` on the calling thread
/// preserves support for `!Send` readers and `!Sync` stores while moving each
/// owned chunk buffer directly into `prepare_fn` without a second allocation.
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
    let worker_count = worker_count.max(1);
    let max_in_flight = worker_count.saturating_mul(2).max(4);
    let (work_tx, work_rx) = mpsc::sync_channel::<(usize, Vec<u8>, u64)>(max_in_flight);
    let (result_tx, result_rx) =
        mpsc::sync_channel::<(usize, Result<(PreparedObject, u64), KernelError>)>(max_in_flight);
    let work_rx = Arc::new(Mutex::new(work_rx));
    let cancel = AtomicBool::new(false);
    let first_err_idx = AtomicUsize::new(usize::MAX);

    let mut batcher = PreparedWindowBatcher::new(store, alg);
    let mut pending: BTreeMap<usize, Result<(PreparedObject, u64), KernelError>> = BTreeMap::new();
    let mut next_index: usize = 0;
    let mut consumer_err: Option<KernelError> = None;

    let panicked = std::thread::scope(|scope| {
        let mut worker_handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let worker_rx = Arc::clone(&work_rx);
            let worker_tx = result_tx.clone();
            let worker_cancel = &cancel;
            let worker_first_err = &first_err_idx;
            let prepare_ref = &prepare_fn;
            worker_handles.push(scope.spawn(move || {
                let mut guard = PanicCancelGuard {
                    cancel: worker_cancel,
                    armed: true,
                };
                loop {
                    if worker_cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let item = {
                        let Ok(rx) = worker_rx.lock() else {
                            break;
                        };
                        rx.recv()
                    };
                    let Ok((idx, encoded, len)) = item else {
                        break;
                    };
                    if worker_cancel.load(Ordering::Relaxed)
                        || idx >= worker_first_err.load(Ordering::Relaxed)
                    {
                        drop(encoded);
                        break;
                    }
                    let res = match prepare_ref(idx, encoded) {
                        Ok(prepared) => Ok((prepared, len)),
                        Err(err) => {
                            worker_first_err.fetch_min(idx, Ordering::Relaxed);
                            Err(err)
                        }
                    };
                    if worker_tx.send((idx, res)).is_err() {
                        break;
                    }
                }
                guard.armed = false;
            }));
        }

        // Drop the calling thread's clones so closing channels never deadlocks.
        drop(work_rx);
        drop(result_tx);

        let mut in_flight: usize = 0;
        let mut idx: usize = 0;
        let mut work_tx = Some(work_tx);

        let drain_ready =
            |pending: &mut BTreeMap<usize, Result<(PreparedObject, u64), KernelError>>,
             next_index: &mut usize,
             batcher: &mut PreparedWindowBatcher<'_>,
             consumer_err: &mut Option<KernelError>|
             -> bool {
                while let Some(item_res) = pending.remove(next_index) {
                    *next_index = next_index.saturating_add(1);
                    match item_res {
                        Ok((prepared, len)) => {
                            if let Err(err) = batcher.push_prepared(prepared, len) {
                                *consumer_err = Some(err);
                                cancel.store(true, Ordering::Relaxed);
                                return false;
                            }
                        }
                        Err(err) => {
                            *consumer_err = Some(err);
                            cancel.store(true, Ordering::Relaxed);
                            return false;
                        }
                    }
                }
                true
            };

        'produce: loop {
            // Drain ready worker results before pulling the next chunk.
            loop {
                match result_rx.try_recv() {
                    Ok((res_idx, res)) => {
                        in_flight = in_flight.saturating_sub(1);
                        pending.insert(res_idx, res);
                        if !drain_ready(
                            &mut pending,
                            &mut next_index,
                            &mut batcher,
                            &mut consumer_err,
                        ) {
                            break 'produce;
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => break 'produce,
                }
            }

            if cancel.load(Ordering::Relaxed) || idx >= first_err_idx.load(Ordering::Relaxed) {
                break;
            }

            // Block for at least one result when in-flight reaches the bound.
            if in_flight >= max_in_flight {
                match result_rx.recv() {
                    Ok((res_idx, res)) => {
                        in_flight = in_flight.saturating_sub(1);
                        pending.insert(res_idx, res);
                        if !drain_ready(
                            &mut pending,
                            &mut next_index,
                            &mut batcher,
                            &mut consumer_err,
                        ) {
                            break 'produce;
                        }
                    }
                    Err(_) => break 'produce,
                }
                if cancel.load(Ordering::Relaxed) || idx >= first_err_idx.load(Ordering::Relaxed) {
                    break;
                }
            }

            let Some(chunk_res) = next_chunk(&mut || batcher.take_buffer()) else {
                break;
            };
            match chunk_res {
                Ok((content, len)) => {
                    let Some(tx) = work_tx.as_ref() else {
                        break;
                    };
                    if tx.send((idx, content, len)).is_err() {
                        break;
                    }
                    in_flight = in_flight.saturating_add(1);
                }
                Err(err) => {
                    first_err_idx.fetch_min(idx, Ordering::Relaxed);
                    pending.insert(idx, Err(err));
                    break;
                }
            }
            match idx.checked_add(1) {
                Some(next) => idx = next,
                None => {
                    first_err_idx.fetch_min(idx, Ordering::Relaxed);
                    pending.insert(
                        idx,
                        Err(KernelError::InvalidParams("too many chunks in file")),
                    );
                    break;
                }
            }
        }

        // Close work_tx so workers finish queued items and exit.
        drop(work_tx.take());

        // Drain any already-pending items and wait for remaining in-flight outputs.
        if consumer_err.is_none()
            && !cancel.load(Ordering::Relaxed)
            && drain_ready(
                &mut pending,
                &mut next_index,
                &mut batcher,
                &mut consumer_err,
            )
        {
            while let Ok((res_idx, res)) = result_rx.recv() {
                in_flight = in_flight.saturating_sub(1);
                pending.insert(res_idx, res);
                if !drain_ready(
                    &mut pending,
                    &mut next_index,
                    &mut batcher,
                    &mut consumer_err,
                ) {
                    break;
                }
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
            }
        }

        // Drop receiver before joining so any blocked worker wakes immediately.
        drop(result_rx);

        let mut any_panic = false;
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
