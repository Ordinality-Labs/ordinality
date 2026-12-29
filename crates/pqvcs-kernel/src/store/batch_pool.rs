//! Bounded persistent worker pool for borrowed-slice store batch operations.
//!
//! Spawns up to `available_parallel_workers().saturating_sub(1)` lazily
//! initialized background worker threads named `ord-store-batch-N`. The calling
//! thread always participates in draining its own batch, preventing deadlock
//! under nested or concurrent callers and eliminating first-item wakeup
//! latency. Small batches (by item count or known total byte volume) execute
//! inline on the calling thread with zero pool synchronization overhead.
//!
//! # Safety
//!
//! This module uses small, isolated `unsafe` blocks to erase the caller's
//! borrow lifetime and generic types while tasks are dispatched to persistent
//! worker threads, and to write results directly into pre-allocated per-index
//! `MaybeUninit<U>` slots.
//!
//! Soundness is enforced by [`BatchGuard`] and [`SlotsGuard`]:
//! - `execute_parallel` cannot return (even if unwinding) until `BatchGuard`
//!   marks the batch closed (`Ordering::SeqCst`) and waits until `in_flight`
//!   reaches `0`, ensuring no background worker holds a pointer into the
//!   caller's stack-allocated `TypedBatch`, input slice, closure, or result
//!   slots.
//! - Each index `0..len` is claimed at most once via
//!   `next_idx.fetch_add(1, Ordering::Relaxed)`, guaranteeing exclusive write
//!   access to `slots_ptr.add(idx)`.
//! - `SlotsGuard` is dropped only after `BatchGuard` has completed waiting for
//!   all workers, dropping every initialized `MaybeUninit<U>` slot on error,
//!   panic, or unwind so no values are leaked. On full success (all `len`
//!   slots written), ownership of the `Vec<MaybeUninit<U>>` allocation is
//!   transferred to `Vec<U>` without copying.

#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};

use super::{
    available_parallel_workers, worker_budget, PARALLEL_INLINE_THRESHOLD, PARALLEL_MIN_BYTES,
};
use crate::error::KernelError;

/// Lifetime- and type-erased batch descriptor shared between the caller and
/// background worker threads.
///
/// `ctx` remains valid for any worker that increments `in_flight` before
/// observing `closed == true`, because [`BatchGuard::drop`] sets `closed = true`
/// and blocks until `in_flight == 0`.
struct RawBatch {
    ctx: *const (),
    exec_fn: unsafe fn(&RawBatch, *const (), usize),
    len: usize,
    next_idx: AtomicUsize,
    first_err_idx: AtomicUsize,
    panicked: AtomicBool,
    closed: AtomicBool,
    in_flight: AtomicUsize,
    done_lock: Mutex<()>,
    done_cv: Condvar,
}

// SAFETY: `RawBatch` dispatches `exec_fn(self, ctx, idx)` where
// `TypedBatch<T, U, F>` requires `T: Sync`, `U: Send`, and
// `F: Fn(&T) -> Result<U, KernelError> + Sync`. Each index `0..len` is claimed
// at most once via `next_idx.fetch_add(1, Relaxed)`, guaranteeing exclusive
// write access per result slot. Lifetime validity is enforced by
// `BatchGuard::drop` waiting for `in_flight == 0` after setting `closed = true`.
unsafe impl Send for RawBatch {}
// SAFETY: Same invariants as `Send` above.
unsafe impl Sync for RawBatch {}

impl RawBatch {
    fn is_exhausted(&self) -> bool {
        if self.closed.load(Ordering::Acquire) || self.panicked.load(Ordering::Acquire) {
            return true;
        }
        let next = self.next_idx.load(Ordering::Relaxed);
        let limit = self.first_err_idx.load(Ordering::Acquire);
        next >= self.len || next >= limit
    }

    fn claim(&self) -> Option<usize> {
        if self.closed.load(Ordering::Acquire) || self.panicked.load(Ordering::Acquire) {
            return None;
        }
        let limit = self.first_err_idx.load(Ordering::Acquire);
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed);
        if idx < self.len && idx < limit {
            Some(idx)
        } else {
            None
        }
    }

    /// Enters a worker execution scope on this batch if it has not been closed.
    ///
    /// Uses `Ordering::SeqCst` paired with [`BatchGuard::drop`] so that either
    /// the worker observes `closed == true` (and never touches `ctx`) or the
    /// caller observes `in_flight > 0` and waits until this guard drops.
    fn try_enter(&self) -> Option<InFlightGuard<'_>> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let guard = InFlightGuard { batch: self };
        if self.closed.load(Ordering::SeqCst) {
            drop(guard);
            return None;
        }
        Some(guard)
    }

    fn leave(&self) {
        if self.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 && self.closed.load(Ordering::SeqCst)
        {
            let _done = self
                .done_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.done_cv.notify_one();
        }
    }

    fn close_and_wait(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if self.in_flight.load(Ordering::SeqCst) == 0 {
            return;
        }
        let mut done = self
            .done_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while self.in_flight.load(Ordering::SeqCst) > 0 {
            done = self
                .done_cv
                .wait(done)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

struct InFlightGuard<'a> {
    batch: &'a RawBatch,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.batch.leave();
    }
}

/// RAII guard that ensures all background workers leave `batch` before any
/// stack-borrowed slice, closure, or result slot in the caller frame can be
/// dropped or returned.
struct BatchGuard<'a> {
    batch: Arc<RawBatch>,
    _lifetime: PhantomData<&'a ()>,
}

impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        self.batch.close_and_wait();
    }
}

/// Owns the pre-allocated per-index `MaybeUninit<U>` result buffer and tracks
/// which indices were initialized so partial results are dropped cleanly on
/// error, panic, or unwind.
struct SlotsGuard<U> {
    slots: ManuallyDrop<Vec<MaybeUninit<U>>>,
    written: Vec<AtomicBool>,
    committed: bool,
}

impl<U> SlotsGuard<U> {
    fn new(len: usize) -> Self {
        let mut slots: Vec<MaybeUninit<U>> = Vec::with_capacity(len);
        // SAFETY: `MaybeUninit<U>` does not require initialization; all `len`
        // elements are within the allocated capacity.
        unsafe {
            slots.set_len(len);
        }
        let mut written = Vec::with_capacity(len);
        for _ in 0..len {
            written.push(AtomicBool::new(false));
        }
        Self {
            slots: ManuallyDrop::new(slots),
            written,
            committed: false,
        }
    }

    fn as_mut_ptr(&mut self) -> *mut MaybeUninit<U> {
        self.slots.as_mut_ptr()
    }

    fn written_slice(&self) -> &[AtomicBool] {
        &self.written
    }

    /// Consumes the guard and transfers the `Vec<MaybeUninit<U>>` allocation
    /// directly into `Vec<U>` if every slot `0..len` was initialized.
    fn into_vec(mut self) -> Result<Vec<U>, KernelError> {
        for flag in &mut self.written {
            if !*flag.get_mut() {
                return Err(KernelError::Io(io::Error::other(
                    "missing parallel worker output",
                )));
            }
        }
        self.committed = true;
        let ptr = self.slots.as_mut_ptr().cast::<U>();
        let len = self.slots.len();
        let cap = self.slots.capacity();
        // SAFETY:
        // - `slots` was allocated by the global allocator as `Vec<MaybeUninit<U>>`.
        // - `MaybeUninit<U>` is `#[repr(transparent)]`, so it has identical
        //   size and alignment to `U`.
        // - Every slot `0..len` was verified as initialized above.
        // - `self.committed = true` prevents `Drop` from freeing or dropping
        //   `self.slots`.
        Ok(unsafe { Vec::from_raw_parts(ptr, len, cap) })
    }
}

impl<U> Drop for SlotsGuard<U> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for (slot, flag) in self.slots.iter_mut().zip(self.written.iter_mut()) {
            if *flag.get_mut() {
                // SAFETY: `flag` is `true` only after `slot.write(val)`
                // succeeded, and `BatchGuard` has already dropped so this
                // thread has exclusive access to `slots`.
                unsafe {
                    slot.assume_init_drop();
                }
            }
        }
        // SAFETY: `self.slots` has not been transferred to `Vec<U>` and is
        // dropped at most once here.
        unsafe {
            ManuallyDrop::drop(&mut self.slots);
        }
    }
}

struct TypedBatch<'a, T, U, F> {
    items: &'a [T],
    f: &'a F,
    slots_ptr: *mut MaybeUninit<U>,
    written: &'a [AtomicBool],
    first_err: Mutex<Option<(usize, KernelError)>>,
}

impl<T, U, F> TypedBatch<'_, T, U, F>
where
    T: Sync,
    U: Send,
    F: Fn(&T) -> Result<U, KernelError> + Sync,
{
    fn execute_index(&self, raw: &RawBatch, idx: usize) {
        let Some(item) = self.items.get(idx) else {
            return;
        };
        let outcome = catch_unwind(AssertUnwindSafe(|| (self.f)(item)));
        match outcome {
            Ok(Ok(val)) => {
                // SAFETY: `idx < self.items.len()` was uniquely claimed via
                // `RawBatch::claim()`, so no other thread accesses `slots_ptr.add(idx)`.
                // `BatchGuard` keeps `slots_ptr` alive until `in_flight == 0`.
                unsafe {
                    (*self.slots_ptr.add(idx)).write(val);
                }
                if let Some(flag) = self.written.get(idx) {
                    flag.store(true, Ordering::Release);
                }
            }
            Ok(Err(err)) => {
                raw.first_err_idx.fetch_min(idx, Ordering::AcqRel);
                let mut guard = self
                    .first_err
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if guard.as_ref().is_none_or(|(best, _)| idx < *best) {
                    *guard = Some((idx, err));
                }
            }
            Err(_) => {
                raw.panicked.store(true, Ordering::Release);
                raw.first_err_idx.store(0, Ordering::Release);
            }
        }
    }
}

/// Monomorphized trampoline function invoked by background workers.
///
/// # Safety
///
/// `ctx` must point to a live `TypedBatch<'_, T, U, F>` and `idx` must have
/// been uniquely claimed from `raw`.
unsafe fn exec_typed_batch<T, U, F>(raw: &RawBatch, ctx: *const (), idx: usize)
where
    T: Sync,
    U: Send,
    F: Fn(&T) -> Result<U, KernelError> + Sync,
{
    // SAFETY: Caller guarantees `ctx` points to a live `TypedBatch<T, U, F>`
    // protected by `InFlightGuard` and `BatchGuard`.
    let typed = unsafe { &*ctx.cast::<TypedBatch<'_, T, U, F>>() };
    typed.execute_index(raw, idx);
}

/// Monomorphized trampoline function invoked by background workers for mutable
/// per-index slices.
///
/// # Safety
///
/// `ctx` must point to a live `TypedBatchMut<'_, T, U, F>` and `idx` must have
/// been uniquely claimed from `raw`.
unsafe fn exec_typed_batch_mut<T, U, F>(raw: &RawBatch, ctx: *const (), idx: usize)
where
    T: Send,
    U: Send,
    F: Fn(&mut T) -> Result<U, KernelError> + Sync,
{
    // SAFETY: Caller guarantees `ctx` points to a live `TypedBatchMut<T, U, F>`
    // protected by `InFlightGuard` and `BatchGuard`.
    let typed = unsafe { &*ctx.cast::<TypedBatchMut<'_, T, U, F>>() };
    typed.execute_index(raw, idx);
}

struct TypedBatchMut<'a, T, U, F> {
    items_ptr: *mut T,
    items_len: usize,
    f: &'a F,
    slots_ptr: *mut MaybeUninit<U>,
    written: &'a [AtomicBool],
    first_err: Mutex<Option<(usize, KernelError)>>,
    _marker: PhantomData<&'a mut [T]>,
}

impl<T, U, F> TypedBatchMut<'_, T, U, F>
where
    T: Send,
    U: Send,
    F: Fn(&mut T) -> Result<U, KernelError> + Sync,
{
    fn execute_index(&self, raw: &RawBatch, idx: usize) {
        if idx >= self.items_len {
            return;
        }
        // SAFETY: `idx < self.items_len` was uniquely claimed via
        // `RawBatch::claim()`, so no other thread accesses `items_ptr.add(idx)`.
        // `T: Send` permits exclusive `&mut T` access on this worker, and
        // `BatchGuard` keeps `items_ptr` alive until `in_flight == 0`.
        let item = unsafe { &mut *self.items_ptr.add(idx) };
        let outcome = catch_unwind(AssertUnwindSafe(|| (self.f)(item)));
        match outcome {
            Ok(Ok(val)) => {
                // SAFETY: `idx` was uniquely claimed via `RawBatch::claim()`.
                unsafe {
                    (*self.slots_ptr.add(idx)).write(val);
                }
                if let Some(flag) = self.written.get(idx) {
                    flag.store(true, Ordering::Release);
                }
            }
            Ok(Err(err)) => {
                raw.first_err_idx.fetch_min(idx, Ordering::AcqRel);
                let mut guard = self
                    .first_err
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if guard.as_ref().is_none_or(|(best, _)| idx < *best) {
                    *guard = Some((idx, err));
                }
            }
            Err(_) => {
                raw.panicked.store(true, Ordering::Release);
                raw.first_err_idx.store(0, Ordering::Release);
            }
        }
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
    loop {
        let batch = {
            let mut state = shared.queue.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if let Some(front) = state.batches.front().cloned() {
                    if front.is_exhausted() {
                        let _ = state.batches.pop_front();
                        continue;
                    }
                    break Some(front);
                }
                if state.shutdown {
                    break None;
                }
                state = shared
                    .cv
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };

        let Some(batch) = batch else {
            return;
        };

        let Some(_in_flight) = batch.try_enter() else {
            continue;
        };

        while let Some(idx) = batch.claim() {
            // SAFETY: `_in_flight` guarantees `batch.ctx` remains live for the
            // duration of `exec_fn`, and `idx` was uniquely claimed by this
            // worker.
            unsafe {
                (batch.exec_fn)(&batch, batch.ctx, idx);
            }
        }
    }
}

pub(super) fn run_inline<T, U>(
    items: &[T],
    f: impl Fn(&T) -> Result<U, KernelError>,
) -> Result<Vec<U>, KernelError> {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(f(item)?);
        }
        Ok(out)
    }));
    match outcome {
        Ok(res) => res,
        Err(_) => Err(worker_panicked_error()),
    }
}

fn run_inline_mut<T, U>(
    items: &mut [T],
    f: impl Fn(&mut T) -> Result<U, KernelError>,
) -> Result<Vec<U>, KernelError> {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut out = Vec::with_capacity(items.len());
        for item in items.iter_mut() {
            out.push(f(item)?);
        }
        Ok(out)
    }));
    match outcome {
        Ok(res) => res,
        Err(_) => Err(worker_panicked_error()),
    }
}

fn worker_panicked_error() -> KernelError {
    KernelError::Io(io::Error::other("parallel worker thread panicked"))
}

/// Bounded persistent worker pool for parallel store batch operations.
///
/// Lazily spawns up to `max_workers.saturating_sub(1)` background threads
/// named `ord-store-batch-N` on the first parallel dispatch. The calling thread
/// participates in draining its own batch so nested and concurrent callers
/// cannot deadlock.
pub struct StoreBatchPool {
    max_workers: usize,
    shared: Arc<PoolShared>,
    spawned_count: AtomicUsize,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl fmt::Debug for StoreBatchPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreBatchPool")
            .field("max_workers", &self.max_workers)
            .field("active_workers", &self.active_workers())
            .finish_non_exhaustive()
    }
}

impl StoreBatchPool {
    /// Returns the lazily initialized process-wide store batch worker pool.
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<StoreBatchPool> = OnceLock::new();
        GLOBAL.get_or_init(|| Self::new(available_parallel_workers()))
    }

    /// Creates a new lazily initialized pool with an explicit bounded worker
    /// count (at least `1`), bypassing environment-based worker budgeting.
    ///
    /// No background OS threads are spawned until the first parallel batch is
    /// dispatched.
    #[doc(hidden)]
    pub fn with_exact_workers(workers: usize) -> Self {
        Self {
            max_workers: workers.max(1),
            shared: Arc::new(PoolShared {
                queue: Mutex::new(PoolQueue {
                    batches: VecDeque::new(),
                    shutdown: false,
                }),
                cv: Condvar::new(),
            }),
            spawned_count: AtomicUsize::new(0),
            handles: Mutex::new(Vec::new()),
        }
    }

    /// Creates a new lazily initialized pool capped at
    /// `worker_budget(max_workers)` total concurrent executors (including the
    /// calling thread).
    ///
    /// No background OS threads are spawned until the first parallel batch is
    /// dispatched.
    pub fn new(max_workers: usize) -> Self {
        Self::with_exact_workers(worker_budget(max_workers))
    }

    /// Returns the bounded maximum total concurrency (background workers plus
    /// calling thread).
    pub const fn max_workers(&self) -> usize {
        self.max_workers
    }

    /// Returns the number of background worker threads currently spawned.
    pub fn active_workers(&self) -> usize {
        self.spawned_count.load(Ordering::Acquire)
    }

    fn ensure_workers(&self, needed_bg: usize) -> usize {
        let max_bg = self.max_workers.saturating_sub(1);
        let target = needed_bg.min(max_bg);
        if target == 0 {
            return 0;
        }
        let current = self.spawned_count.load(Ordering::Acquire);
        if current >= target {
            return current;
        }
        let mut handles = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        let is_shutdown = self
            .shared
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .shutdown;
        if is_shutdown {
            return 0;
        }
        while handles.len() < target {
            let shared = Arc::clone(&self.shared);
            let index = handles.len();
            match thread::Builder::new()
                .name(format!("ord-store-batch-{index}"))
                .spawn(move || worker_loop(shared))
            {
                Ok(handle) => {
                    handles.push(handle);
                    self.spawned_count.store(handles.len(), Ordering::Release);
                }
                Err(_) => break,
            }
        }
        handles.len()
    }

    /// Applies `f` to every item in `items` across the pool when
    /// `items.len() > PARALLEL_INLINE_THRESHOLD`, or inline otherwise.
    pub fn try_map_slice<T, U>(
        &self,
        items: &[T],
        f: impl Fn(&T) -> Result<U, KernelError> + Sync,
    ) -> Result<Vec<U>, KernelError>
    where
        T: Sync,
        U: Send,
    {
        if items.len() <= PARALLEL_INLINE_THRESHOLD || self.max_workers <= 1 {
            return run_inline(items, f);
        }
        self.execute_parallel(items, f)
    }

    /// Applies `f` to every item in `items` inline when `total_bytes` is below
    /// `PARALLEL_MIN_BYTES` (or fewer than 2 items), otherwise dispatches across
    /// the pool.
    pub fn try_map_slice_with_bytes<T, U>(
        &self,
        items: &[T],
        total_bytes: usize,
        f: impl Fn(&T) -> Result<U, KernelError> + Sync,
    ) -> Result<Vec<U>, KernelError>
    where
        T: Sync,
        U: Send,
    {
        if items.len() <= 1 || total_bytes < PARALLEL_MIN_BYTES || self.max_workers <= 1 {
            return run_inline(items, f);
        }
        self.execute_parallel(items, f)
    }

    /// Applies `f` mutably to every item in `items` inline when `total_bytes`
    /// is below `PARALLEL_MIN_BYTES` (or fewer than 2 items), otherwise
    /// dispatches across the pool with lock-free exclusive per-index access.
    pub(crate) fn try_map_slice_mut_with_bytes<T, U>(
        &self,
        items: &mut [T],
        total_bytes: usize,
        f: impl Fn(&mut T) -> Result<U, KernelError> + Sync,
    ) -> Result<Vec<U>, KernelError>
    where
        T: Send,
        U: Send,
    {
        if items.len() <= 1 || total_bytes < PARALLEL_MIN_BYTES || self.max_workers <= 1 {
            return run_inline_mut(items, f);
        }
        self.execute_parallel_mut(items, f)
    }

    fn execute_parallel_mut<T, U, F>(&self, items: &mut [T], f: F) -> Result<Vec<U>, KernelError>
    where
        T: Send,
        U: Send,
        F: Fn(&mut T) -> Result<U, KernelError> + Sync,
    {
        let len = items.len();
        if len == 0 {
            return Ok(Vec::new());
        }
        let needed_bg = len.saturating_sub(1);
        let bg_workers = self.ensure_workers(needed_bg);
        if bg_workers == 0 {
            return run_inline_mut(items, f);
        }

        let mut slots = SlotsGuard::<U>::new(len);
        let slots_ptr = slots.as_mut_ptr();
        let written = slots.written_slice();

        let typed = TypedBatchMut {
            items_ptr: items.as_mut_ptr(),
            items_len: len,
            f: &f,
            slots_ptr,
            written,
            first_err: Mutex::new(None),
            _marker: PhantomData,
        };

        let raw = Arc::new(RawBatch {
            // SAFETY: Lifetime erasure is sound because `batch_guard` drops
            // before `typed` and `slots`, waiting until `in_flight == 0`.
            ctx: (&raw const typed).cast::<()>(),
            exec_fn: exec_typed_batch_mut::<T, U, F>,
            len,
            next_idx: AtomicUsize::new(0),
            first_err_idx: AtomicUsize::new(usize::MAX),
            panicked: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            done_lock: Mutex::new(()),
            done_cv: Condvar::new(),
        });

        let batch_guard = BatchGuard {
            batch: Arc::clone(&raw),
            _lifetime: PhantomData,
        };

        {
            let mut state = self
                .shared
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !state.shutdown {
                state.batches.push_back(Arc::clone(&raw));
                drop(state);
                if len == 2 {
                    self.shared.cv.notify_one();
                } else {
                    self.shared.cv.notify_all();
                }
            }
        }

        while let Some(idx) = raw.claim() {
            typed.execute_index(&raw, idx);
        }

        drop(batch_guard);

        let panicked = raw.panicked.load(Ordering::Acquire);
        let first_err = typed
            .first_err
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);

        if panicked {
            return Err(worker_panicked_error());
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
        slots.into_vec()
    }

    fn execute_parallel<T, U, F>(&self, items: &[T], f: F) -> Result<Vec<U>, KernelError>
    where
        T: Sync,
        U: Send,
        F: Fn(&T) -> Result<U, KernelError> + Sync,
    {
        let len = items.len();
        if len == 0 {
            return Ok(Vec::new());
        }
        let needed_bg = len.saturating_sub(1);
        let bg_workers = self.ensure_workers(needed_bg);
        if bg_workers == 0 {
            return run_inline(items, f);
        }

        // Declaration order is critical for drop soundness:
        // 1. `slots` owns the pre-allocated `MaybeUninit<U>` buffer and `written` flags.
        // 2. `typed` borrows `items`, `f`, and `slots`.
        // 3. `batch_guard` is declared last, so it drops FIRST (setting `closed`
        //    and waiting until `in_flight == 0`), guaranteeing no background
        //    worker can touch `typed` or `slots` after `batch_guard` drops.
        let mut slots = SlotsGuard::<U>::new(len);
        let slots_ptr = slots.as_mut_ptr();
        let written = slots.written_slice();

        let typed = TypedBatch {
            items,
            f: &f,
            slots_ptr,
            written,
            first_err: Mutex::new(None),
        };

        let raw = Arc::new(RawBatch {
            // SAFETY: Lifetime erasure is sound because `batch_guard` drops
            // before `typed` and `slots`, waiting until `in_flight == 0`.
            ctx: (&raw const typed).cast::<()>(),
            exec_fn: exec_typed_batch::<T, U, F>,
            len,
            next_idx: AtomicUsize::new(0),
            first_err_idx: AtomicUsize::new(usize::MAX),
            panicked: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            done_lock: Mutex::new(()),
            done_cv: Condvar::new(),
        });

        let batch_guard = BatchGuard {
            batch: Arc::clone(&raw),
            _lifetime: PhantomData,
        };

        {
            let mut state = self
                .shared
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !state.shutdown {
                state.batches.push_back(Arc::clone(&raw));
                drop(state);
                if len == 2 {
                    self.shared.cv.notify_one();
                } else {
                    self.shared.cv.notify_all();
                }
            }
        }

        // Calling thread participates in draining its own batch so there is
        // zero wakeup latency for the first item and deadlock is impossible
        // under nested or concurrent callers.
        while let Some(idx) = raw.claim() {
            typed.execute_index(&raw, idx);
        }

        // Wait for all background workers to leave `raw` before inspecting
        // `typed` and `slots`.
        drop(batch_guard);

        let panicked = raw.panicked.load(Ordering::Acquire);
        let first_err = typed
            .first_err
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);

        if panicked {
            return Err(worker_panicked_error());
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
        slots.into_vec()
    }
}

impl Drop for StoreBatchPool {
    fn drop(&mut self) {
        {
            let mut state = self
                .shared
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.shutdown = true;
        }
        self.shared.cv.notify_all();
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
            self.spawned_count.store(0, Ordering::Release);
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            let _ = handle.join();
        }
    }
}
