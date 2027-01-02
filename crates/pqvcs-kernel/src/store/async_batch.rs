//! Non-blocking owned and scoped batch submission for [`StoreBatchPool`].
//!
//! Allows the calling thread to submit an owned or scope-borrowed window of
//! work to the persistent background worker pool and immediately regain control
//! to overlap I/O, chunking, or store flushes with background SHA-384 hashing.
//!
//! # Safety
//!
//! `OwnedTypedBatch<S, U, F>` is heap-allocated via `Box::into_raw` so moving
//! [`AsyncBatchHandle`] or [`ScopedBatchHandle`] never moves or retags the
//! allocation pointed to by `RawBatch::ctx`. `slots_ptr` is initialized in
//! place after `Box::into_raw` and before the batch is published to the worker
//! queue.
//!
//! [`AsyncBatchHandle::drop`] and [`ScopedBatchHandle::drop`] always call
//! `raw.close_and_wait()` before reclaiming `Box::from_raw(ctx)`, guaranteeing
//! that no background worker can access `state`, `f`, or `slots` after the
//! handle drops or finishes.
//!
//! For [`BatchScope`], every parallel `Arc<RawBatch>` is registered in the
//! scope's active list before being enqueued. Even if a caller leaks a
//! [`ScopedBatchHandle`] via `std::mem::forget`, the scope's drop guard calls
//! `RawBatch::close_and_wait()` on every remaining active batch before
//! [`StoreBatchPool::scope`] returns or unwinds, keeping borrowed `'env` data
//! sound.

#![allow(unsafe_code)]

use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use super::batch_pool::{worker_panicked_error, RawBatch, SlotsGuard, StoreBatchPool};
use super::PARALLEL_MIN_BYTES;
use crate::error::KernelError;

struct OwnedTypedBatch<S, U, F> {
    state: S,
    len: usize,
    f: F,
    slots: SlotsGuard<U>,
    slots_ptr: *mut MaybeUninit<U>,
    first_err: Mutex<Option<(usize, KernelError)>>,
}

impl<S, U, F> OwnedTypedBatch<S, U, F>
where
    S: Send + Sync,
    U: Send,
    F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync,
{
    fn execute_index(&self, raw: &RawBatch, idx: usize) {
        if idx >= self.len {
            return;
        }
        let outcome = catch_unwind(AssertUnwindSafe(|| (self.f)(&self.state, idx)));
        match outcome {
            Ok(Ok(val)) => {
                // SAFETY: `idx < self.len` was uniquely claimed via
                // `RawBatch::claim()`, so no other thread accesses
                // `slots_ptr.add(idx)`. `RawBatch::close_and_wait()` keeps
                // `OwnedTypedBatch` and `slots` alive until `in_flight == 0`.
                unsafe {
                    (*self.slots_ptr.add(idx)).write(val);
                }
                if let Some(flag) = self.slots.written_slice().get(idx) {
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

/// Monomorphized trampoline function invoked by background workers for owned
/// and scoped asynchronous batches.
///
/// # Safety
///
/// `ctx` must point to a live `OwnedTypedBatch<S, U, F>` allocated via
/// `Box::into_raw` and `idx` must have been uniquely claimed from `raw`.
unsafe fn exec_owned_typed_batch<S, U, F>(raw: &RawBatch, ctx: *const (), idx: usize)
where
    S: Send + Sync,
    U: Send,
    F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync,
{
    // SAFETY: Caller guarantees `ctx` points to a live `OwnedTypedBatch`
    // protected by `InFlightGuard` and `close_and_wait`.
    let typed = unsafe { &*ctx.cast::<OwnedTypedBatch<S, U, F>>() };
    typed.execute_index(raw, idx);
}

fn run_inline_indexed<S, U, F>(state: &S, len: usize, f: F) -> Result<Vec<U>, KernelError>
where
    F: Fn(&S, usize) -> Result<U, KernelError>,
{
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut out = Vec::with_capacity(len);
        for idx in 0..len {
            out.push(f(state, idx)?);
        }
        Ok(out)
    }));
    match outcome {
        Ok(res) => res,
        Err(_) => Err(worker_panicked_error()),
    }
}

fn remove_active(active: &Mutex<Vec<Arc<RawBatch>>>, raw: &Arc<RawBatch>) {
    let mut guard = active.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(pos) = guard.iter().position(|entry| Arc::ptr_eq(entry, raw)) {
        let _ = guard.swap_remove(pos);
    }
}

enum AsyncBatchInner<S, U, F> {
    Inline {
        state: S,
        len: usize,
        f: F,
    },
    Parallel {
        raw: Arc<RawBatch>,
        ctx: *mut OwnedTypedBatch<S, U, F>,
    },
}

/// Handle to an owned batch submitted to [`StoreBatchPool::submit_owned`].
///
/// Background workers execute items concurrently while the calling thread
/// performs other work. Calling [`Self::finish`] helps drain any remaining
/// unclaimed items, waits for in-flight workers, and returns both the owned
/// `state` and the ordered outputs.
///
/// Dropping the handle without calling [`Self::finish`] cancels unclaimed items
/// and blocks until all in-flight workers exit before freeing `state` and any
/// partial outputs.
#[allow(missing_debug_implementations)]
pub(crate) struct AsyncBatchHandle<S, U, F> {
    inner: Option<AsyncBatchInner<S, U, F>>,
}

impl<S, U, F> AsyncBatchHandle<S, U, F>
where
    S: Send + Sync,
    U: Send,
    F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync,
{
    /// Helps drain any remaining unclaimed items on the calling thread, waits
    /// for all in-flight background workers to finish, and returns the owned
    /// `state` paired with the ordered outputs.
    pub(crate) fn finish(mut self) -> Result<(S, Vec<U>), KernelError> {
        if matches!(self.inner, Some(AsyncBatchInner::Inline { .. })) {
            let Some(AsyncBatchInner::Inline { state, len, f }) = self.inner.take() else {
                return Err(KernelError::Io(io::Error::other(
                    "async batch handle already finished",
                )));
            };
            let out = run_inline_indexed(&state, len, f)?;
            return Ok((state, out));
        }

        if let Some(AsyncBatchInner::Parallel { raw, ctx }) = &self.inner {
            // SAFETY: `self.inner` still owns `ctx` and `Self::drop` will run
            // `raw.close_and_wait()` before freeing `ctx` even on unwind.
            let typed = unsafe { &**ctx };
            while let Some(idx) = raw.claim() {
                typed.execute_index(raw, idx);
            }
            raw.close_and_wait();
        }

        let Some(AsyncBatchInner::Parallel { raw, ctx }) = self.inner.take() else {
            return Err(KernelError::Io(io::Error::other(
                "async batch handle already finished",
            )));
        };

        // SAFETY: `raw.close_and_wait()` completed above, so no background
        // worker holds any reference to `ctx` or its `slots`. `self.inner` is
        // now `None`, so `Drop` will not free `ctx` again.
        let owned = unsafe { Box::from_raw(ctx) };
        let panicked = raw.panicked.load(Ordering::Acquire);
        let first_err = owned
            .first_err
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);

        if panicked {
            return Err(worker_panicked_error());
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
        let out = owned.slots.into_vec()?;
        Ok((owned.state, out))
    }
}

impl<S, U, F> Drop for AsyncBatchHandle<S, U, F> {
    fn drop(&mut self) {
        if let Some(AsyncBatchInner::Parallel { raw, ctx }) = self.inner.take() {
            raw.close_and_wait();
            // SAFETY: `raw.close_and_wait()` guarantees all background workers
            // have exited and no references to `ctx` remain. `ctx` was created
            // with `Box::into_raw` and has not been freed yet.
            unsafe {
                drop(Box::from_raw(ctx));
            }
        }
    }
}

/// RAII guard that closes and joins any active batches left in a [`BatchScope`]
/// (including handles leaked via `std::mem::forget`) before the scope exits.
struct ScopeActiveGuard<'a> {
    active: &'a Mutex<Vec<Arc<RawBatch>>>,
}

impl Drop for ScopeActiveGuard<'_> {
    fn drop(&mut self) {
        let remaining =
            std::mem::take(&mut *self.active.lock().unwrap_or_else(PoisonError::into_inner));
        for raw in remaining {
            raw.close_and_wait();
        }
    }
}

/// Scope for submitting non-blocking batches that borrow `'env` state and
/// closures on [`StoreBatchPool`].
///
/// Created by [`StoreBatchPool::scope`]. Every parallel batch submitted through
/// this scope is guaranteed to complete `RawBatch::close_and_wait` before the
/// enclosing `scope` call returns or unwinds, even if a returned
/// [`ScopedBatchHandle`] is leaked.
#[allow(missing_debug_implementations)]
pub(crate) struct BatchScope<'scope, 'env: 'scope> {
    pool: &'scope StoreBatchPool,
    active: &'scope Mutex<Vec<Arc<RawBatch>>>,
    _scope: PhantomData<&'scope mut &'scope ()>,
    _env: PhantomData<&'env mut &'env ()>,
}

/// Handle to a borrowed batch submitted via [`BatchScope::submit`].
///
/// Calling [`Self::finish`] or dropping the handle closes and joins any
/// in-flight background workers and unregisters the batch from the enclosing
/// [`BatchScope`].
#[allow(missing_debug_implementations)]
pub(crate) struct ScopedBatchHandle<'scope, S, U, F> {
    inner: Option<AsyncBatchHandle<S, U, F>>,
    scope_active: Option<&'scope Mutex<Vec<Arc<RawBatch>>>>,
    raw: Option<Arc<RawBatch>>,
}

impl<S, U, F> ScopedBatchHandle<'_, S, U, F>
where
    S: Send + Sync,
    U: Send,
    F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync,
{
    /// Helps drain any remaining unclaimed items on the calling thread, waits
    /// for all in-flight background workers to finish, unregisters the batch
    /// from the enclosing scope, and returns `state` paired with the ordered
    /// outputs.
    pub(crate) fn finish(mut self) -> Result<(S, Vec<U>), KernelError> {
        let res = match self.inner.take() {
            Some(inner) => inner.finish(),
            None => Err(KernelError::Io(io::Error::other(
                "scoped batch handle already finished",
            ))),
        };
        if let (Some(active), Some(raw)) = (self.scope_active.take(), self.raw.take()) {
            remove_active(active, &raw);
        }
        res
    }
}

impl<S, U, F> Drop for ScopedBatchHandle<'_, S, U, F> {
    fn drop(&mut self) {
        // Drop `inner` first so `raw.close_and_wait()` completes and `ctx` is
        // reclaimed before unregistering from the scope.
        drop(self.inner.take());
        if let (Some(active), Some(raw)) = (self.scope_active.take(), self.raw.take()) {
            remove_active(active, &raw);
        }
    }
}

impl<'scope, 'env: 'scope> BatchScope<'scope, 'env> {
    /// Submits a scope-borrowed batch of `len` indexed tasks for non-blocking
    /// parallel execution on background workers, returning a
    /// [`ScopedBatchHandle`] immediately.
    ///
    /// Falls back to deferred inline execution when `len == 0`,
    /// `total_bytes < PARALLEL_MIN_BYTES`, or `self.pool.max_workers() <= 1`.
    pub(crate) fn submit<S, U, F>(
        &'scope self,
        state: S,
        len: usize,
        total_bytes: usize,
        f: F,
    ) -> ScopedBatchHandle<'scope, S, U, F>
    where
        S: Send + Sync + 'scope,
        U: Send + 'scope,
        F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync + 'scope,
    {
        // SAFETY: `submit_unchecked` registers `raw` in `self.active` before
        // enqueueing, and `ScopeActiveGuard` calls `raw.close_and_wait()` on
        // every remaining active batch before `StoreBatchPool::scope` returns
        // or unwinds, so workers cannot access `'scope`/`'env` borrows after
        // the scope ends even if the returned handle is forgotten.
        let (inner, raw) = unsafe {
            self.pool
                .submit_unchecked(state, len, total_bytes, f, Some(self.active))
        };
        let scope_active = raw.as_ref().map(|_| self.active);
        ScopedBatchHandle {
            inner: Some(inner),
            scope_active,
            raw,
        }
    }
}

impl StoreBatchPool {
    /// Runs `f` with a [`BatchScope`] that allows submitting non-blocking
    /// batches borrowing `'env` data and closures.
    ///
    /// Blocks until every batch submitted within `f` has completed
    /// `RawBatch::close_and_wait` before returning or unwinding, even if a
    /// [`ScopedBatchHandle`] is leaked.
    pub(crate) fn scope<'env, F, R>(&self, f: F) -> R
    where
        F: for<'scope> FnOnce(&'scope BatchScope<'scope, 'env>) -> R,
    {
        // Declaration order is critical: `_guard` drops after `f(&scope)`
        // returns or unwinds (and after `scope` ends), closing and joining any
        // remaining active batches before `'env` borrows can expire.
        let active = Mutex::new(Vec::new());
        let _guard = ScopeActiveGuard { active: &active };
        let scope = BatchScope {
            pool: self,
            active: &active,
            _scope: PhantomData,
            _env: PhantomData,
        };
        f(&scope)
    }

    /// Submits an owned batch of `len` indexed tasks for non-blocking parallel
    /// execution on background workers, returning an [`AsyncBatchHandle`]
    /// immediately.
    ///
    /// Falls back to deferred inline execution when `len == 0`,
    /// `total_bytes < PARALLEL_MIN_BYTES`, or `self.max_workers() <= 1`.
    pub(crate) fn submit_owned<S, U, F>(
        &self,
        state: S,
        len: usize,
        total_bytes: usize,
        f: F,
    ) -> AsyncBatchHandle<S, U, F>
    where
        S: Send + Sync + 'static,
        U: Send + 'static,
        F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync + 'static,
    {
        // SAFETY: `S`, `U`, and `F` are `'static`, so even if the caller leaks
        // `AsyncBatchHandle`, no borrowed references can dangle.
        let (handle, _) = unsafe { self.submit_unchecked(state, len, total_bytes, f, None) };
        handle
    }

    /// Shared submission path for owned (`'static`) and scoped (`'env`) batches.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that either `S`, `U`, and `F` are `'static`,
    /// or `scope_active` is guarded by a [`ScopeActiveGuard`] that calls
    /// `RawBatch::close_and_wait()` on all registered batches before any
    /// borrowed lifetimes in `S`, `U`, or `F` end.
    unsafe fn submit_unchecked<S, U, F>(
        &self,
        state: S,
        len: usize,
        total_bytes: usize,
        f: F,
        scope_active: Option<&Mutex<Vec<Arc<RawBatch>>>>,
    ) -> (AsyncBatchHandle<S, U, F>, Option<Arc<RawBatch>>)
    where
        S: Send + Sync,
        U: Send,
        F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync,
    {
        if len == 0 || total_bytes < PARALLEL_MIN_BYTES || self.max_workers() <= 1 {
            return (
                AsyncBatchHandle {
                    inner: Some(AsyncBatchInner::Inline { state, len, f }),
                },
                None,
            );
        }
        let bg_workers = self.ensure_workers(len);
        if bg_workers == 0 {
            return (
                AsyncBatchHandle {
                    inner: Some(AsyncBatchInner::Inline { state, len, f }),
                },
                None,
            );
        }

        let boxed = Box::new(OwnedTypedBatch {
            state,
            len,
            f,
            slots: SlotsGuard::<U>::new(len),
            slots_ptr: ptr::null_mut(),
            first_err: Mutex::new(None),
        });
        let ctx = Box::into_raw(boxed);
        // SAFETY: `ctx` is uniquely owned here before publishing to workers,
        // and will never move before `Box::from_raw` after `close_and_wait()`.
        unsafe {
            (*ctx).slots_ptr = (*ctx).slots.as_mut_ptr();
        }

        let raw = Arc::new(RawBatch {
            ctx: ctx.cast::<()>(),
            exec_fn: exec_owned_typed_batch::<S, U, F>,
            len,
            next_idx: AtomicUsize::new(0),
            first_err_idx: AtomicUsize::new(usize::MAX),
            panicked: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            done_lock: Mutex::new(()),
            done_cv: Condvar::new(),
        });

        // Register in `scope_active` BEFORE enqueueing so every published
        // batch is tracked even if enqueueing or subsequent code unwinds.
        if let Some(active) = scope_active {
            active
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Arc::clone(&raw));
        }

        self.enqueue_raw(Arc::clone(&raw), len);

        let raw_out = scope_active.map(|_| Arc::clone(&raw));
        (
            AsyncBatchHandle {
                inner: Some(AsyncBatchInner::Parallel { raw, ctx }),
            },
            raw_out,
        )
    }
}
