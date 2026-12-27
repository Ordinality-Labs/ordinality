//! Process-global persistent helper worker for overlapping composite signature halves.
//!
//! Composite ML-DSA-87 + ECDSA P-384 signing and single-signature verification
//! perform two independent cryptographic operations over the same immutable `M'`
//! byte slice. This module maintains one persistent background worker thread
//! (with its own reusable [`VerifyScratch`]) so the caller thread executes the
//! longer half while the helper worker runs the shorter half in parallel.
//!
//! Execution falls back inline on the calling thread whenever:
//! - `available_parallelism() <= 1`,
//! - spawning the worker thread fails,
//! - the worker is already busy serving another caller (non-blocking try-claim), or
//! - a thread-local re-entrancy guard is active.
//!
//! # Safety
//!
//! This module uses a small, isolated `unsafe` block to erase the caller's
//! borrow lifetime while a single job runs on the persistent worker thread.
//! Soundness is enforced by [`DispatchGuard`]: `ClaimedHalfWorker::run` cannot
//! return (even if `caller_op` unwinds) until the worker thread has finished
//! writing to the caller's stack-allocated [`JobData`] and signaled completion.
//! The worker runs inside [`panic::catch_unwind`] so a worker panic never
//! poisons the worker thread or skips completion signaling.

#![allow(unsafe_code)]

use std::cell::Cell;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;

use super::sign::VerifyScratch;
use crate::error::SigError;

thread_local! {
    /// True while a thread is inside `caller_op` or on the persistent half-worker
    /// thread itself, preventing nested dispatch and deadlock.
    static IN_HALF_WORKER: Cell<bool> = const { Cell::new(false) };
}

struct ReentrancyGuard;

impl ReentrancyGuard {
    fn enter() -> Self {
        let _ = IN_HALF_WORKER.try_with(|flag| flag.set(true));
        Self
    }
}

impl Drop for ReentrancyGuard {
    fn drop(&mut self) {
        let _ = IN_HALF_WORKER.try_with(|flag| flag.set(false));
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn wait_unpoisoned<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    match cv.wait(guard) {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

struct RawJob {
    run: fn(*mut (), &mut Result<VerifyScratch, SigError>),
    data: *mut (),
}

// SAFETY: `RawJob` is only constructed by `ClaimedHalfWorker::run` for
// `W: Send` and `Rw: Send`, and `DispatchGuard` guarantees `data` remains
// valid and exclusively owned by the worker until completion is signaled.
unsafe impl Send for RawJob {}

struct WorkerState {
    job: Option<RawJob>,
    done: bool,
}

struct WorkerShared {
    busy: AtomicBool,
    done_flag: AtomicBool,
    state: Mutex<WorkerState>,
    work_cv: Condvar,
    done_cv: Condvar,
}

impl WorkerShared {
    fn wait_done(&self) {
        if self.done_flag.load(Ordering::Acquire) {
            return;
        }
        let mut state = lock_unpoisoned(&self.state);
        while !state.done {
            state = wait_unpoisoned(&self.done_cv, state);
        }
    }
}

fn worker_loop(shared: Arc<WorkerShared>) {
    let _ = IN_HALF_WORKER.try_with(|flag| flag.set(true));
    let mut scratch = VerifyScratch::new();
    loop {
        let job = {
            let mut state = lock_unpoisoned(&shared.state);
            loop {
                if let Some(job) = state.job.take() {
                    break job;
                }
                state = wait_unpoisoned(&shared.work_cv, state);
            }
        };

        (job.run)(job.data, &mut scratch);

        let mut state = lock_unpoisoned(&shared.state);
        state.done = true;
        shared.done_flag.store(true, Ordering::Release);
        shared.done_cv.notify_one();
    }
}

fn global_worker() -> Option<&'static WorkerShared> {
    static GLOBAL: OnceLock<Option<Arc<WorkerShared>>> = OnceLock::new();
    GLOBAL
        .get_or_init(|| {
            let cpus = thread::available_parallelism()
                .map(NonZeroUsize::get)
                .unwrap_or(1);
            if cpus <= 1 {
                return None;
            }
            let shared = Arc::new(WorkerShared {
                busy: AtomicBool::new(false),
                done_flag: AtomicBool::new(true),
                state: Mutex::new(WorkerState {
                    job: None,
                    done: true,
                }),
                work_cv: Condvar::new(),
                done_cv: Condvar::new(),
            });
            let worker_shared = Arc::clone(&shared);
            let spawned = thread::Builder::new()
                .name("pqvcs-half-worker".to_owned())
                .spawn(move || worker_loop(worker_shared));
            match spawned {
                Ok(_handle) => Some(shared),
                Err(_) => None,
            }
        })
        .as_deref()
}

struct JobData<W, Rw> {
    op: Option<W>,
    result: Option<thread::Result<Rw>>,
}

fn run_job<W, Rw>(data: *mut (), scratch: &mut Result<VerifyScratch, SigError>)
where
    W: FnOnce(&mut Result<VerifyScratch, SigError>) -> Rw + Send,
    Rw: Send,
{
    // SAFETY: `data` points to a live `JobData<W, Rw>` on the caller's stack.
    // The caller does not access `JobData` between publishing the job and
    // `DispatchGuard::drop` observing completion.
    let job = unsafe { &mut *data.cast::<JobData<W, Rw>>() };
    if let Some(op) = job.op.take() {
        let res = panic::catch_unwind(AssertUnwindSafe(|| op(scratch)));
        job.result = Some(res);
    }
}

struct DispatchGuard<'a> {
    shared: &'static WorkerShared,
    dispatched: bool,
    _lifetime: PhantomData<&'a mut ()>,
}

impl Drop for DispatchGuard<'_> {
    fn drop(&mut self) {
        if self.dispatched {
            self.shared.wait_done();
        }
        self.shared.busy.store(false, Ordering::Release);
    }
}

/// Exclusive, non-blocking claim on the process-global persistent half-worker.
pub(crate) struct ClaimedHalfWorker {
    shared: &'static WorkerShared,
}

impl Drop for ClaimedHalfWorker {
    fn drop(&mut self) {
        self.shared.busy.store(false, Ordering::Release);
    }
}

/// Attempts to claim the process-global persistent half-worker without blocking.
///
/// Returns `None` when running on a single-core host, when the worker could not
/// be spawned, when another caller currently owns the worker, or when the
/// current thread is already inside a half-worker operation.
pub(crate) fn try_claim() -> Option<ClaimedHalfWorker> {
    let reentrant = IN_HALF_WORKER.try_with(Cell::get).unwrap_or(true);
    if reentrant {
        return None;
    }
    let shared = global_worker()?;
    if shared
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        Some(ClaimedHalfWorker { shared })
    } else {
        None
    }
}

impl ClaimedHalfWorker {
    /// Runs `worker_op` on the persistent helper worker concurrently with
    /// `caller_op` on the calling thread, joining the worker before returning.
    ///
    /// Returns `(caller_result, Some(worker_result))` on normal completion, or
    /// `(caller_result, None)` if `worker_op` panicked.
    pub(crate) fn run<W, C, Rw, Rc>(self, worker_op: W, caller_op: C) -> (Rc, Option<Rw>)
    where
        W: FnOnce(&mut Result<VerifyScratch, SigError>) -> Rw + Send,
        C: FnOnce() -> Rc,
        Rw: Send,
    {
        let shared = self.shared;
        // Transfer responsibility for releasing `shared.busy` to `DispatchGuard`.
        let _claim = std::mem::ManuallyDrop::new(self);

        let mut job_data = JobData {
            op: Some(worker_op),
            result: None,
        };
        let mut guard = DispatchGuard {
            shared,
            dispatched: false,
            _lifetime: PhantomData,
        };

        let data_ptr = ptr::addr_of_mut!(job_data).cast::<()>();
        shared.done_flag.store(false, Ordering::Relaxed);
        {
            let mut state = lock_unpoisoned(&shared.state);
            state.done = false;
            state.job = Some(RawJob {
                run: run_job::<W, Rw>,
                data: data_ptr,
            });
            guard.dispatched = true;
        }
        shared.work_cv.notify_one();

        let caller_res = {
            let _reentrancy = ReentrancyGuard::enter();
            caller_op()
        };

        // Block until the worker has finished touching `job_data` and release `busy`.
        drop(guard);

        let worker_res = match job_data.result.take() {
            Some(Ok(val)) => Some(val),
            Some(Err(_)) | None => None,
        };
        (caller_res, worker_res)
    }
}
