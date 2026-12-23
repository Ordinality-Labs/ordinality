//! Pipelined chunk preparation and bounded window batching for [`super::store_file`].

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::store::{ObjectStore, PreparedObject};

use super::{encode_chunk, MAX_BATCH_BYTES, MAX_BATCH_CHUNKS};

/// Encodes and hashes `content` as a validated [`PreparedObject`] chunk.
pub(super) fn prepare_chunk(
    alg: HashAlgorithm,
    content: &[u8],
) -> Result<PreparedObject, KernelError> {
    let bytes = encode_chunk(content)?;
    let id = ObjectId::of_encoded(alg, &bytes);
    Ok(PreparedObject::new_validated(id, bytes))
}

/// Extracts a checked slice and length for one FastCDC chunk.
pub(super) fn slice_chunk(
    data: &[u8],
    offset: usize,
    length: usize,
) -> Result<(&[u8], u64), KernelError> {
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
pub(super) fn put_prepared_batch_with(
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
pub(super) fn store_chunks_serial<'a>(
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
pub(super) fn run_pipelined_chunks<'a, I, F>(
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
