//! Pipelined chunk hashing and bounded window batching for [`super::store_file`].

use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::chunk_header;
use crate::store::{ObjectStore, PreparedObject};

use super::{encode_chunk, MAX_BATCH_BYTES, MAX_BATCH_CHUNKS};

/// Computes the canonical chunk [`ObjectId`] directly from `content` without
/// allocating or copying the payload.
pub(super) fn hash_chunk(alg: HashAlgorithm, content: &[u8]) -> Result<ObjectId, KernelError> {
    let header = chunk_header(content.len())?;
    Ok(ObjectId::of_encoded_slices(alg, &[&header, content]))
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
                    || self.window_bytes.saturating_add(len) > MAX_BATCH_BYTES)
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

    fn finish(mut self) -> Result<Vec<(ObjectId, u64)>, KernelError> {
        self.flush()?;
        Ok(self.chunks)
    }
}

/// Hashes, deduplicates, encodes, and stores chunks serially without spawning any threads.
pub(super) fn store_chunks_serial<'a>(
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

type WindowSlice<'a> = Vec<(usize, &'a [u8], u64)>;
type WorkerResults = Vec<(usize, Result<ObjectId, KernelError>)>;

struct WindowJob<'a> {
    items: WindowSlice<'a>,
    next: AtomicUsize,
    first_err_idx: AtomicUsize,
}

struct DispatchState<'a> {
    generation: usize,
    job: Option<Arc<WindowJob<'a>>>,
    closed: bool,
}

enum WorkerMsg {
    Done(WorkerResults),
    Panicked,
}

/// Notifies the coordinator if a worker thread unwinds due to a panic so the
/// coordinator never deadlocks waiting for its completion message.
struct PanicGuard {
    done_tx: mpsc::Sender<WorkerMsg>,
    armed: bool,
}

impl Drop for PanicGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.done_tx.send(WorkerMsg::Panicked);
        }
    }
}

/// Collects the next bounded window of `(global_idx, content, len)` slices on
/// the calling thread, capped at `MAX_BATCH_CHUNKS` and `MAX_BATCH_BYTES`.
fn next_window<'a, I>(
    chunks_iter: &mut I,
    next_global_idx: &mut usize,
    pending_item: &mut Option<(&'a [u8], u64)>,
) -> (WindowSlice<'a>, Option<KernelError>)
where
    I: Iterator<Item = Result<(&'a [u8], u64), KernelError>>,
{
    let mut window = Vec::with_capacity(MAX_BATCH_CHUNKS);
    let mut window_bytes: u64 = 0;

    loop {
        if window.len() >= MAX_BATCH_CHUNKS {
            break;
        }
        let (content, len) = if let Some(item) = pending_item.take() {
            item
        } else {
            let Some(chunk_res) = chunks_iter.next() else {
                break;
            };
            match chunk_res {
                Ok(item) => item,
                Err(err) => return (window, Some(err)),
            }
        };

        if !window.is_empty() && window_bytes.saturating_add(len) > MAX_BATCH_BYTES {
            *pending_item = Some((content, len));
            break;
        }

        let idx = *next_global_idx;
        match idx.checked_add(1) {
            Some(next) => *next_global_idx = next,
            None => {
                return (
                    window,
                    Some(KernelError::InvalidParams("too many chunks in file")),
                );
            }
        }

        window.push((idx, content, len));
        window_bytes = window_bytes.saturating_add(len);
    }

    (window, None)
}

/// Slices bounded chunk windows on the calling thread, hashes each window in
/// parallel across one scoped worker set using lock-free `AtomicUsize` index
/// claiming, and deduplicates/flushes results to `store` on the calling thread.
pub(super) fn run_pipelined_chunks<'a, I, F>(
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
    let dispatch = (
        Mutex::new(DispatchState::<'a> {
            generation: 0,
            job: None,
            closed: false,
        }),
        Condvar::new(),
    );
    let (done_tx, done_rx) = mpsc::channel::<WorkerMsg>();

    let mut batcher = PreparedWindowBatcher::new(store, alg);
    let mut next_global_idx: usize = 0;
    let mut pending_item: Option<(&'a [u8], u64)> = None;
    let mut fatal_err: Option<KernelError> = None;

    let panicked = std::thread::scope(|scope| {
        let mut worker_handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let worker_dispatch = &dispatch;
            let worker_tx = done_tx.clone();
            let hash_ref = &hash_fn;
            worker_handles.push(scope.spawn(move || {
                let mut guard = PanicGuard {
                    done_tx: worker_tx,
                    armed: true,
                };
                let mut seen_gen: usize = 0;
                loop {
                    let job = {
                        let (lock, cvar) = worker_dispatch;
                        let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        while !state.closed && state.generation == seen_gen {
                            state = cvar.wait(state).unwrap_or_else(PoisonError::into_inner);
                        }
                        if state.closed {
                            break;
                        }
                        seen_gen = state.generation;
                        match state.job.as_ref() {
                            Some(job) => Arc::clone(job),
                            None => continue,
                        }
                    };

                    let mut local = Vec::new();
                    loop {
                        let limit = job.first_err_idx.load(Ordering::Relaxed);
                        let local_idx = job.next.fetch_add(1, Ordering::Relaxed);
                        let Some(&(global_idx, content, _)) = job.items.get(local_idx) else {
                            break;
                        };
                        if global_idx >= limit {
                            break;
                        }
                        match hash_ref(global_idx, content) {
                            Ok(id) => local.push((local_idx, Ok(id))),
                            Err(err) => {
                                job.first_err_idx.fetch_min(global_idx, Ordering::Relaxed);
                                local.push((local_idx, Err(err)));
                                break;
                            }
                        }
                    }

                    if guard.done_tx.send(WorkerMsg::Done(local)).is_err() {
                        break;
                    }
                }
                guard.armed = false;
            }));
        }

        // Drop the calling thread's sender clone so channel closure is observable.
        drop(done_tx);

        let mut worker_panicked = false;
        let mut generation: usize = 0;

        loop {
            let (window, iter_err) =
                next_window(&mut chunks_iter, &mut next_global_idx, &mut pending_item);
            if window.is_empty() {
                if let Some(err) = iter_err {
                    fatal_err = Some(err);
                }
                break;
            }

            let window_len = window.len();
            let job = Arc::new(WindowJob {
                items: window,
                next: AtomicUsize::new(0),
                first_err_idx: AtomicUsize::new(usize::MAX),
            });

            generation = generation.saturating_add(1);
            {
                let (lock, cvar) = &dispatch;
                let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                state.job = Some(Arc::clone(&job));
                state.generation = generation;
                cvar.notify_all();
            }

            let mut slots: Vec<Option<ObjectId>> = (0..window_len).map(|_| None).collect();
            let mut first_err: Option<(usize, KernelError)> = None;

            for _ in 0..worker_count {
                match done_rx.recv() {
                    Ok(WorkerMsg::Done(local)) => {
                        for (local_idx, res) in local {
                            match res {
                                Ok(id) => {
                                    if let Some(slot) = slots.get_mut(local_idx) {
                                        *slot = Some(id);
                                    }
                                }
                                Err(err) => {
                                    if first_err.as_ref().is_none_or(|(best, _)| local_idx < *best)
                                    {
                                        first_err = Some((local_idx, err));
                                    }
                                }
                            }
                        }
                    }
                    Ok(WorkerMsg::Panicked) | Err(_) => {
                        job.first_err_idx.store(0, Ordering::Relaxed);
                        worker_panicked = true;
                        break;
                    }
                }
            }

            if worker_panicked {
                break;
            }

            if let Some((_, err)) = first_err {
                fatal_err = Some(err);
                break;
            }

            for ((_, content, len), slot) in job.items.iter().zip(slots) {
                let Some(id) = slot else {
                    fatal_err = Some(KernelError::Io(io::Error::other(
                        "missing parallel worker output",
                    )));
                    break;
                };
                if let Err(err) = batcher.push(id, content, *len) {
                    fatal_err = Some(err);
                    break;
                }
            }

            if fatal_err.is_some() {
                break;
            }

            if let Some(err) = iter_err {
                fatal_err = Some(err);
                break;
            }
        }

        // Signal all workers to exit and drop receiver before joining so no worker can block.
        {
            let (lock, cvar) = &dispatch;
            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.job = None;
            cvar.notify_all();
        }
        drop(done_rx);

        for handle in worker_handles {
            if handle.join().is_err() {
                worker_panicked = true;
            }
        }
        worker_panicked
    });

    if let Some(err) = fatal_err {
        return Err(err);
    }
    if panicked {
        return Err(KernelError::Io(io::Error::other(
            "parallel worker thread panicked",
        )));
    }
    batcher.finish()
}
