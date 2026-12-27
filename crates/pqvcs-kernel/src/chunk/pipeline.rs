//! Pipelined chunk hashing, preparation, and bounded window batching for
//! [`super::store_file`] and [`super::store_file_reader`].

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::chunk_header;
use crate::store::{ObjectStore, PreparedObject, StoreBatchPool};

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

/// Soft byte cap for [`PreparedWindowBatcher`] before flushing a batch to
/// the backing [`ObjectStore`] so streaming large files stays memory-bounded.
const PREPARED_WINDOW_MAX_BYTES: u64 = 8 << 20;

/// Deduplicates hashed chunks against the store and current window before
/// encoding, then flushes bounded windows on the calling thread.
struct PreparedWindowBatcher<'a> {
    store: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    window_objects: Vec<PreparedObject>,
    window_seen: HashSet<ObjectId>,
    window_bytes: u64,
    chunks: Vec<(ObjectId, u64)>,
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
        let _ids = put_prepared_batch_with(self.store, self.alg, objects)?;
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
            let bytes = encode_chunk(content)?;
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
        let id = prepared.id().clone();
        let duplicate = self.window_seen.contains(&id) || self.store.contains(&id)?;
        if !duplicate {
            if !self.window_objects.is_empty()
                && (self.window_objects.len() >= MAX_BATCH_CHUNKS
                    || self.window_bytes.saturating_add(len) > PREPARED_WINDOW_MAX_BYTES)
            {
                self.flush()?;
            }
            self.window_seen.insert(id.clone());
            self.window_objects.push(prepared);
            self.window_bytes = self.window_bytes.saturating_add(len);
        }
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

/// Collects bounded chunk windows on the calling thread, hashes each window in
/// parallel on [`StoreBatchPool::global`], and flushes contiguous deduplicated
/// windows to `store` on the calling thread.
///
/// Keeping both `chunks_iter` and `PreparedWindowBatcher` on the calling thread
/// preserves support for `!Sync` stores while eliminating per-file OS thread
/// spawns and keeping peak memory bounded to one window.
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

    loop {
        window.clear();
        let mut window_bytes: u64 = 0;
        let mut iter_err: Option<KernelError> = None;

        while window.len() < MAX_BATCH_CHUNKS {
            if !window.is_empty() && window_bytes >= PREPARED_WINDOW_MAX_BYTES {
                break;
            }
            let Some(chunk_res) = chunks_iter.next() else {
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
                Ok((content, len)) => {
                    window_bytes = window_bytes.saturating_add(len);
                    window.push((idx, content, len));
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
            let hashed = StoreBatchPool::global().try_map_slice_with_bytes(
                &window,
                dispatch_bytes,
                |&(idx, content, len)| {
                    let id = hash_fn(idx, content)?;
                    Ok((id, content, len))
                },
            )?;
            if let Some(err) = iter_err {
                return Err(err);
            }
            for (id, content, len) in hashed {
                batcher.push(id, content, len)?;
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
    let mut batcher = PreparedWindowBatcher::new(store, alg);
    let mut window: Vec<(usize, Mutex<Vec<u8>>, u64)> = Vec::with_capacity(MAX_BATCH_CHUNKS);
    let mut next_idx: usize = 0;

    loop {
        window.clear();
        let mut window_bytes: u64 = 0;
        let mut iter_err: Option<KernelError> = None;

        while window.len() < MAX_BATCH_CHUNKS {
            if !window.is_empty() && window_bytes >= PREPARED_WINDOW_MAX_BYTES {
                break;
            }
            let Some(chunk_res) = chunks_iter.next() else {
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
                    window.push((idx, Mutex::new(encoded), len));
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
            let prepared_window = StoreBatchPool::global().try_map_slice_with_bytes(
                &window,
                dispatch_bytes,
                |(idx, encoded_slot, len)| {
                    let encoded = {
                        let mut guard = encoded_slot.lock().unwrap_or_else(PoisonError::into_inner);
                        std::mem::take(&mut *guard)
                    };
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
