//! Non-blocking owned batch submission for [`StoreBatchPool`].
//!
//! Allows the calling thread to submit an owned window of work to the
//! persistent background worker pool and immediately regain control to overlap
//! I/O, chunking, or store flushes with background SHA-384 hashing.
//!
//! # Safety
//!
//! `OwnedTypedBatch<S, U, F>` is heap-allocated via `Box::into_raw` so moving
//! [`AsyncBatchHandle`] never moves or retags the allocation pointed to by
//! `RawBatch::ctx`. `slots_ptr` is initialized in place after `Box::into_raw`
//! and before the batch is published to the worker queue.
//!
//! [`AsyncBatchHandle::drop`] always calls `raw.close_and_wait()` before
//! reclaiming `Box::from_raw(ctx)`, guaranteeing that no background worker can
//! access `state`, `f`, or `slots` after the handle drops or finishes.

#![allow(unsafe_code)]

use std::io;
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
    S: Send + Sync + 'static,
    U: Send + 'static,
    F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync + 'static,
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
/// asynchronous batches.
///
/// # Safety
///
/// `ctx` must point to a live `OwnedTypedBatch<S, U, F>` allocated via
/// `Box::into_raw` and `idx` must have been uniquely claimed from `raw`.
unsafe fn exec_owned_typed_batch<S, U, F>(raw: &RawBatch, ctx: *const (), idx: usize)
where
    S: Send + Sync + 'static,
    U: Send + 'static,
    F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync + 'static,
{
    // SAFETY: Caller guarantees `ctx` points to a live `OwnedTypedBatch`
    // protected by `InFlightGuard` and `AsyncBatchHandle`'s `close_and_wait`.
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
    S: Send + Sync + 'static,
    U: Send + 'static,
    F: Fn(&S, usize) -> Result<U, KernelError> + Send + Sync + 'static,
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

impl StoreBatchPool {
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
        if len == 0 || total_bytes < PARALLEL_MIN_BYTES || self.max_workers() <= 1 {
            return AsyncBatchHandle {
                inner: Some(AsyncBatchInner::Inline { state, len, f }),
            };
        }
        let bg_workers = self.ensure_workers(len);
        if bg_workers == 0 {
            return AsyncBatchHandle {
                inner: Some(AsyncBatchInner::Inline { state, len, f }),
            };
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

        self.enqueue_raw(Arc::clone(&raw), len);

        AsyncBatchHandle {
            inner: Some(AsyncBatchInner::Parallel { raw, ctx }),
        }
    }
}

#[cfg(test)]
#[path = "async_batch_tests.rs"]
mod tests;
