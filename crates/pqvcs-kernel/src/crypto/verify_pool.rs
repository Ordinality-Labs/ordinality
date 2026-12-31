//! Bounded persistent verification worker pool with per-worker [`VerifyScratch`].
//!
//! Each background worker thread owns one reusable [`VerifyScratch`] (which
//! retains an `EVP_MD_CTX` under `mldsa-context`), and the calling thread
//! participates in draining its own batch via a thread-local [`VerifyScratch`].
//! Batches of zero or one task, pools with one worker, or re-entrant calls
//! execute inline with zero mutex or condvar overhead.
//!
//! # Safety
//!
//! This module uses a small, isolated `unsafe` boundary to erase caller borrow
//! lifetimes and task/result types while batches are dispatched to persistent
//! worker threads. Soundness is enforced by [`BatchGuard`]: neither
//! `verify_batch_into` nor `run_batch_with_scratch` can return (even if
//! unwinding) until every task in the batch has completed and no worker holds a
//! pointer into caller memory. Each task index is claimed at most once via an
//! atomic counter, so workers write only to disjoint output slots.

#![allow(unsafe_code)]

use std::any::Any;
use std::cell::{Cell, RefCell, RefMut};
use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use super::keys::SigAlgorithm;
use super::sign::{ParsedVerifyKey, VerifyScratch};
use crate::error::SigError;

thread_local! {
    static LOCAL_SCRATCH: RefCell<Option<VerifyScratch>> = const { RefCell::new(None) };
    static POOL_EXEC_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// RAII guard tracking whether the current thread is executing inside
/// `worker_loop` or borrowing `LOCAL_SCRATCH`.
struct PoolExecGuard;

impl PoolExecGuard {
    fn enter() -> Self {
        POOL_EXEC_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for PoolExecGuard {
    fn drop(&mut self) {
        POOL_EXEC_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

fn is_in_pool_exec() -> bool {
    POOL_EXEC_DEPTH.with(|depth| depth.get() > 0)
}

/// Borrows the thread-local [`VerifyScratch`] as `&mut Result<VerifyScratch, SigError>`
/// while marking the thread as active inside pool execution.
///
/// If `LOCAL_SCRATCH` is already mutably borrowed on this thread (re-entrant
/// call), falls back to a fresh stack-local [`VerifyScratch`] so `RefCell`
/// never double-borrows.
fn with_local_scratch_res<R>(f: impl FnOnce(&mut Result<VerifyScratch, SigError>) -> R) -> R {
    let _exec_guard = PoolExecGuard::enter();
    LOCAL_SCRATCH.with(|cell| {
        if let Ok(mut slot) = cell.try_borrow_mut() {
            let scratch = match slot.take() {
                Some(existing) => Ok(existing),
                None => VerifyScratch::new(),
            };
            struct RestoreScratch<'a> {
                slot: RefMut<'a, Option<VerifyScratch>>,
                scratch: Result<VerifyScratch, SigError>,
            }
            impl Drop for RestoreScratch<'_> {
                fn drop(&mut self) {
                    if let Ok(s) = std::mem::replace(&mut self.scratch, Err(SigError::Malformed)) {
                        *self.slot = Some(s);
                    }
                }
            }
            let mut restore = RestoreScratch { slot, scratch };
            f(&mut restore.scratch)
        } else {
            let mut fallback = VerifyScratch::new();
            f(&mut fallback)
        }
    })
}

/// Executes `f` across `tasks` inline on the calling thread using the
/// thread-local [`VerifyScratch`] without initializing [`VerifyWorkerPool::global`].
pub(super) fn run_inline_with_scratch<T, R, F>(tasks: &[T], f: F) -> Vec<R>
where
    F: Fn(&T, &mut Result<VerifyScratch, SigError>) -> R,
{
    if tasks.is_empty() {
        return Vec::new();
    }
    with_local_scratch_res(|scratch| tasks.iter().map(|task| f(task, scratch)).collect())
}

/// One borrowed signature verification task for batch execution.
#[derive(Clone, Copy)]
pub struct VerifyTask<'a> {
    /// Pre-parsed public key handle.
    pub key: &'a ParsedVerifyKey,
    /// Exact signed payload bytes.
    pub payload: &'a [u8],
    /// Signature algorithm claimed by the signature.
    pub alg: SigAlgorithm,
    /// Borrowed signature bytes.
    pub signature: &'a [u8],
}

impl fmt::Debug for VerifyTask<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyTask")
            .field("key", &self.key)
            .field("payload_len", &self.payload.len())
            .field("alg", &self.alg)
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

impl<'a> VerifyTask<'a> {
    /// Creates a borrowed verification task.
    pub const fn new(
        key: &'a ParsedVerifyKey,
        payload: &'a [u8],
        alg: SigAlgorithm,
        signature: &'a [u8],
    ) -> Self {
        Self {
            key,
            payload,
            alg,
            signature,
        }
    }
}

/// Type-erased per-index execution trampoline invoked by worker threads and the
/// participating caller thread.
type ExecFn = unsafe fn(ctx: *const (), idx: usize, scratch: &mut Result<VerifyScratch, SigError>);

/// Lifetime- and type-erased batch descriptor shared between the caller and workers.
///
/// `ctx` remains valid until `remaining` reaches 0, because [`BatchGuard::drop`]
/// blocks the caller thread until `done` is true.
struct RawBatch {
    ctx: *const (),
    exec: ExecFn,
    len: usize,
    next_idx: AtomicUsize,
    remaining: AtomicUsize,
    panicked: AtomicBool,
    panic_payload: Mutex<Option<Box<dyn Any + Send>>>,
    done_lock: Mutex<bool>,
    done_cv: Condvar,
}

// SAFETY: `ctx` points to a caller-stack context whose shared inputs are `Sync`
// and whose output slots are written exclusively per uniquely claimed index
// `0..len` via `next_idx.fetch_add(1, Relaxed)`. Lifetime validity is enforced
// by `BatchGuard::drop` waiting for `remaining == 0`.
unsafe impl Send for RawBatch {}
// SAFETY: Same invariants as `Send` above.
unsafe impl Sync for RawBatch {}

impl RawBatch {
    fn new(ctx: *const (), exec: ExecFn, len: usize) -> Arc<Self> {
        Arc::new(Self {
            ctx,
            exec,
            len,
            next_idx: AtomicUsize::new(0),
            remaining: AtomicUsize::new(len),
            panicked: AtomicBool::new(false),
            panic_payload: Mutex::new(None),
            done_lock: Mutex::new(false),
            done_cv: Condvar::new(),
        })
    }

    fn claim(&self) -> Option<usize> {
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed);
        if idx < self.len {
            Some(idx)
        } else {
            None
        }
    }

    fn execute_index(&self, idx: usize, scratch: &mut Result<VerifyScratch, SigError>) {
        if !self.panicked.load(Ordering::Acquire) {
            // SAFETY: `idx < self.len` was uniquely claimed via `claim()`, and
            // `BatchGuard` keeps `self.ctx` alive until `remaining == 0`.
            if let Err(payload) = panic::catch_unwind(AssertUnwindSafe(|| unsafe {
                (self.exec)(self.ctx, idx, scratch)
            })) {
                self.panicked.store(true, Ordering::Release);
                let mut guard = match self.panic_payload.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if guard.is_none() {
                    *guard = Some(payload);
                }
            }
        }

        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut done = match self.done_lock.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *done = true;
            self.done_cv.notify_one();
        }
    }

    fn take_panic(&self) -> Option<Box<dyn Any + Send>> {
        let mut guard = match self.panic_payload.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.take()
    }

    fn wait_done(&self) {
        if self.remaining.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut done = match self.done_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        while !*done {
            done = match self.done_cv.wait(done) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}

struct BatchGuard<'a> {
    batch: Arc<RawBatch>,
    _lifetime: PhantomData<&'a ()>,
}

impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        self.batch.wait_done();
    }
}

/// Uninitialized output buffer for generic batch results `R` with per-slot
/// initialization tracking so initialized values are dropped cleanly on panic
/// without requiring `R: Default`.
struct SlotBuffer<R> {
    slots: Vec<MaybeUninit<R>>,
    init: Vec<AtomicBool>,
}

impl<R> SlotBuffer<R> {
    fn new(len: usize) -> Self {
        let mut slots = Vec::with_capacity(len);
        slots.resize_with(len, MaybeUninit::uninit);
        let init = (0..len).map(|_| AtomicBool::new(false)).collect();
        Self { slots, init }
    }

    fn into_vec(mut self) -> Vec<R> {
        let mut out = Vec::with_capacity(self.slots.len());
        for (slot, flag) in self.slots.iter_mut().zip(self.init.iter_mut()) {
            if *flag.get_mut() {
                *flag.get_mut() = false;
                // SAFETY: `flag` was set to `true` immediately after
                // `slot.write(value)` and we cleared it before taking ownership.
                out.push(unsafe { slot.assume_init_read() });
            }
        }
        out
    }
}

impl<R> Drop for SlotBuffer<R> {
    fn drop(&mut self) {
        for (slot, flag) in self.slots.iter_mut().zip(self.init.iter_mut()) {
            if *flag.get_mut() {
                // SAFETY: `flag` is only set to `true` immediately after
                // `slot.write(value)` succeeded, and `BatchGuard` drops before
                // `SlotBuffer` so no worker still accesses these slots.
                unsafe {
                    slot.assume_init_drop();
                }
            }
        }
    }
}

struct GenericBatchCtx<'a, T, R, F> {
    tasks: &'a [T],
    f: &'a F,
    slots_ptr: *mut MaybeUninit<R>,
    init_ptr: *const AtomicBool,
}

unsafe fn exec_generic<T, R, F>(
    ctx: *const (),
    idx: usize,
    scratch: &mut Result<VerifyScratch, SigError>,
) where
    T: Sync,
    R: Send,
    F: Fn(&T, &mut Result<VerifyScratch, SigError>) -> R + Sync,
{
    // SAFETY: `ctx` points to a live `GenericBatchCtx` kept alive by
    // `BatchGuard` until `remaining == 0`, and `idx < tasks.len()` is uniquely
    // claimed by this thread.
    let ctx = unsafe { &*ctx.cast::<GenericBatchCtx<'_, T, R, F>>() };
    let Some(task) = ctx.tasks.get(idx) else {
        return;
    };
    let value = (ctx.f)(task, scratch);
    // SAFETY: `idx` is uniquely owned by this thread and both pointers have
    // length `ctx.tasks.len()`.
    unsafe {
        (*ctx.slots_ptr.add(idx)).write(value);
        (*ctx.init_ptr.add(idx)).store(true, Ordering::Release);
    }
}

struct VerifyBatchIntoCtx<'a> {
    tasks: &'a [VerifyTask<'a>],
    results_ptr: *mut Result<(), SigError>,
}

unsafe fn exec_verify_batch_into(
    ctx: *const (),
    idx: usize,
    scratch: &mut Result<VerifyScratch, SigError>,
) {
    // SAFETY: `ctx` points to a live `VerifyBatchIntoCtx` kept alive by
    // `BatchGuard` until `remaining == 0`, and `idx < tasks.len()` is uniquely
    // claimed by this thread.
    let ctx = unsafe { &*ctx.cast::<VerifyBatchIntoCtx<'_>>() };
    let Some(task) = ctx.tasks.get(idx) else {
        return;
    };
    let result = match scratch {
        Ok(s) => match panic::catch_unwind(AssertUnwindSafe(|| {
            task.key
                .verify_signature_bytes(s, task.payload, task.alg, task.signature)
        })) {
            Ok(res) => res,
            Err(_) => Err(SigError::Malformed),
        },
        Err(err) => Err(err.clone()),
    };
    // SAFETY: `idx` is uniquely owned by this thread and `results_ptr` has at
    // least `ctx.tasks.len()` elements.
    unsafe {
        *ctx.results_ptr.add(idx) = result;
    }
}

struct PoolQueue {
    batches: VecDeque<Arc<RawBatch>>,
    shutdown: bool,
}

struct PoolShared {
    queue: Mutex<PoolQueue>,
    cv: Condvar,
}

fn worker_loop(shared: Arc<PoolShared>) {
    let _worker_guard = PoolExecGuard::enter();
    let mut scratch = VerifyScratch::new();
    loop {
        let work = {
            let mut state = match shared.queue.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            loop {
                if let Some(batch) = state.batches.front().cloned() {
                    if let Some(idx) = batch.claim() {
                        if idx.saturating_add(1) >= batch.len {
                            let _ = state.batches.pop_front();
                        }
                        break Some((batch, idx));
                    }
                    let _ = state.batches.pop_front();
                    continue;
                }
                if state.shutdown {
                    break None;
                }
                state = match shared.cv.wait(state) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        };

        let Some((batch, mut idx)) = work else {
            return;
        };

        loop {
            batch.execute_index(idx, &mut scratch);
            match batch.claim() {
                Some(next) => idx = next,
                None => break,
            }
        }
    }
}

/// Bounded persistent worker pool for parallel signature verification.
///
/// Spawns up to `available_parallelism() - 1` background worker threads lazily
/// on demand (0 on single-core hosts), each owning a reusable [`VerifyScratch`].
/// The calling thread also participates in batch execution using a thread-local
/// [`VerifyScratch`], avoiding oversubscription and preventing deadlock when
/// multiple caller threads submit batches concurrently.
pub struct VerifyWorkerPool {
    total_workers: usize,
    max_bg_workers: usize,
    spawned_bg_workers: AtomicUsize,
    shared: Arc<PoolShared>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl fmt::Debug for VerifyWorkerPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyWorkerPool")
            .field("total_workers", &self.total_workers)
            .field(
                "spawned_bg_workers",
                &self.spawned_bg_workers.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

static GLOBAL: OnceLock<VerifyWorkerPool> = OnceLock::new();

impl VerifyWorkerPool {
    /// Returns the process-global bounded persistent verification worker pool,
    /// sized to the host's cached available CPU parallelism.
    pub fn global() -> &'static Self {
        GLOBAL.get_or_init(|| Self::new_with_total_workers(crate::store::host_parallelism()))
    }

    /// Returns whether the process-global verification worker pool has been
    /// initialized.
    #[doc(hidden)]
    pub fn is_global_initialized() -> bool {
        GLOBAL.get().is_some()
    }

    /// Creates a bounded persistent worker pool with up to `max_workers`
    /// concurrent executors (clamped to `1..=available_parallelism()`).
    ///
    /// Background `pqvcs-verify-*` threads are spawned lazily on demand up to
    /// `(batch.len() - 1).min(max_bg_workers)` so small batches never spawn
    /// idle worker threads.
    pub fn new(max_workers: usize) -> Self {
        let host_cpus = crate::store::host_parallelism();
        Self::new_with_total_workers(max_workers.clamp(1, host_cpus))
    }

    fn new_with_total_workers(total_workers: usize) -> Self {
        let total_workers = total_workers.max(1);
        let max_bg_workers = total_workers.saturating_sub(1);
        let shared = Arc::new(PoolShared {
            queue: Mutex::new(PoolQueue {
                batches: VecDeque::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
        });
        Self {
            total_workers,
            max_bg_workers,
            spawned_bg_workers: AtomicUsize::new(0),
            shared,
            handles: Mutex::new(Vec::new()),
        }
    }

    /// Total concurrent verification capacity (background workers plus caller).
    pub const fn worker_count(&self) -> usize {
        self.total_workers
    }

    /// Number of background worker threads lazily spawned so far.
    #[doc(hidden)]
    pub fn spawned_worker_count(&self) -> usize {
        self.spawned_bg_workers.load(Ordering::Acquire)
    }

    /// Lazily spawns background worker threads up to
    /// `(batch_len - 1).min(self.max_bg_workers)`.
    fn ensure_workers_for_batch(&self, batch_len: usize) {
        let needed = batch_len.saturating_sub(1).min(self.max_bg_workers);
        if needed == 0 || self.spawned_bg_workers.load(Ordering::Acquire) >= needed {
            return;
        }
        let mut handles = match self.handles.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        while handles.len() < needed {
            let index = handles.len();
            let shared_clone = Arc::clone(&self.shared);
            let builder = thread::Builder::new().name(format!("pqvcs-verify-{index}"));
            match builder.spawn(move || worker_loop(shared_clone)) {
                Ok(handle) => {
                    handles.push(handle);
                    self.spawned_bg_workers
                        .store(handles.len(), Ordering::Release);
                }
                Err(_) => break,
            }
        }
    }

    /// Enqueues `batch`, wakes workers, participates from the calling thread,
    /// and waits via `BatchGuard` until every task in `batch` has completed.
    fn dispatch_and_drain(&self, batch: &Arc<RawBatch>) {
        let guard = BatchGuard {
            batch: Arc::clone(batch),
            _lifetime: PhantomData,
        };

        self.ensure_workers_for_batch(batch.len);

        if self.spawned_bg_workers.load(Ordering::Acquire) > 0 {
            {
                let mut state = match self.shared.queue.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                state.batches.push_back(Arc::clone(batch));
            }
            if batch.len == 2 {
                self.shared.cv.notify_one();
            } else {
                self.shared.cv.notify_all();
            }
        }

        // Calling thread participates in executing its own batch so there is
        // zero wakeup latency for the first task and deadlock is impossible.
        if let Some(mut idx) = batch.claim() {
            with_local_scratch_res(|scratch| loop {
                batch.execute_index(idx, scratch);
                match batch.claim() {
                    Some(next) => idx = next,
                    None => break,
                }
            });
        }

        drop(guard);
    }

    /// Runs `f` across `tasks` in parallel using this persistent worker pool,
    /// providing each worker with its reusable [`VerifyScratch`] and returning
    /// results in exact input index order.
    ///
    /// Executes inline when `tasks.len() <= 1`, `self.worker_count() <= 1`, or
    /// when called re-entrantly from inside pool execution.
    #[doc(hidden)]
    pub fn run_batch_with_scratch<T, R, F>(&self, tasks: &[T], f: F) -> Vec<R>
    where
        T: Sync,
        R: Send,
        F: Fn(&T, &mut Result<VerifyScratch, SigError>) -> R + Sync,
    {
        let len = tasks.len();
        if len == 0 {
            return Vec::new();
        }

        if len == 1 || self.total_workers <= 1 || is_in_pool_exec() {
            return with_local_scratch_res(|scratch| {
                tasks.iter().map(|task| f(task, scratch)).collect()
            });
        }

        let mut output = SlotBuffer::<R>::new(len);
        let ctx = GenericBatchCtx {
            tasks,
            f: &f,
            slots_ptr: output.slots.as_mut_ptr(),
            init_ptr: output.init.as_ptr(),
        };
        let batch = RawBatch::new((&raw const ctx).cast::<()>(), exec_generic::<T, R, F>, len);

        self.dispatch_and_drain(&batch);

        if let Some(payload) = batch.take_panic() {
            drop(output);
            panic::resume_unwind(payload);
        }

        output.into_vec()
    }

    /// Verifies a single borrowed signature inline using a thread-local
    /// [`VerifyScratch`] with zero pool synchronization overhead.
    pub fn verify_one(
        key: &ParsedVerifyKey,
        payload: &[u8],
        alg: SigAlgorithm,
        signature: &[u8],
    ) -> Result<(), SigError> {
        with_local_scratch_res(|scratch| match scratch {
            Ok(s) => key.verify_signature_bytes(s, payload, alg, signature),
            Err(err) => Err(err.clone()),
        })
    }

    /// Verifies `tasks` and writes each outcome into the corresponding index
    /// of `results` (for `0..tasks.len().min(results.len())`).
    ///
    /// Executes inline with zero synchronization overhead when the batch has
    /// at most one task, the pool has only one worker, or the call is
    /// re-entrant.
    pub fn verify_batch_into(
        &self,
        tasks: &[VerifyTask<'_>],
        results: &mut [Result<(), SigError>],
    ) {
        let len = tasks.len().min(results.len());
        if len == 0 {
            return;
        }
        let Some(task_slice) = tasks.get(..len) else {
            return;
        };
        let Some(result_slice) = results.get_mut(..len) else {
            return;
        };

        if len == 1 || self.total_workers <= 1 || is_in_pool_exec() {
            with_local_scratch_res(|scratch| match scratch {
                Ok(s) => {
                    for (task, slot) in task_slice.iter().zip(result_slice.iter_mut()) {
                        *slot = task.key.verify_signature_bytes(
                            s,
                            task.payload,
                            task.alg,
                            task.signature,
                        );
                    }
                }
                Err(err) => {
                    for slot in result_slice.iter_mut() {
                        *slot = Err(err.clone());
                    }
                }
            });
            return;
        }

        let ctx = VerifyBatchIntoCtx {
            tasks: task_slice,
            results_ptr: result_slice.as_mut_ptr(),
        };
        let batch = RawBatch::new((&raw const ctx).cast::<()>(), exec_verify_batch_into, len);

        self.dispatch_and_drain(&batch);
    }

    /// Verifies `tasks` in parallel using this persistent worker pool and
    /// returns one `Result<(), SigError>` per task in identical index order.
    pub fn verify_batch(&self, tasks: &[VerifyTask<'_>]) -> Vec<Result<(), SigError>> {
        if tasks.is_empty() {
            return Vec::new();
        }
        let mut results = vec![Err(SigError::Malformed); tasks.len()];
        self.verify_batch_into(tasks, &mut results);
        results
    }
}

impl Drop for VerifyWorkerPool {
    fn drop(&mut self) {
        {
            let mut state = match self.shared.queue.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.shutdown = true;
        }
        self.shared.cv.notify_all();
        let mut handles = match self.handles.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        for handle in handles.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Verifies `tasks` using the process-global bounded persistent worker pool,
/// executing empty and single-task batches inline without initializing the
/// background worker threads.
pub fn verify_batch(tasks: &[VerifyTask<'_>]) -> Vec<Result<(), SigError>> {
    if tasks.is_empty() {
        return Vec::new();
    }
    if let [task] = tasks {
        return vec![VerifyWorkerPool::verify_one(
            task.key,
            task.payload,
            task.alg,
            task.signature,
        )];
    }
    VerifyWorkerPool::global().verify_batch(tasks)
}
