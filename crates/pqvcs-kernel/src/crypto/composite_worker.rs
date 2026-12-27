//! Lazy single-thread persistent worker for overlapping independent ML-DSA-87
//! and ECDSA P-384 composite key operations.
//!
//! Spawns at most one background thread on multi-core hosts. Single-core hosts,
//! OS thread-spawn failures, and concurrent callers (via non-blocking
//! `try_lock`) fall back to inline serial execution without queuing or
//! deadlock. All inputs and outputs are owned `Send + 'static` values, keeping
//! this module 100% safe Rust under `#![deny(unsafe_code)]`.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;

use zeroize::Zeroizing;

use super::keys::{EcdsaPrivate, MlDsaPrivate, MLDSA_SEED_LEN};
use super::secret::{generate_exportable_ecdsa, ECDSA_FORM_LEN};
use crate::error::KernelError;

type ExportableEcdsaResult = Result<(EcdsaPrivate, Zeroizing<[u8; ECDSA_FORM_LEN]>), KernelError>;

enum WorkerJob {
    ExpandMlDsa(Zeroizing<[u8; MLDSA_SEED_LEN]>),
    GenerateEcdsa,
    GenerateExportableEcdsa,
}

enum WorkerOutput {
    MlDsa(Result<MlDsaPrivate, KernelError>),
    Ecdsa(Result<EcdsaPrivate, KernelError>),
    ExportableEcdsa(ExportableEcdsaResult),
    Panicked,
}

struct WorkerState {
    job: Option<WorkerJob>,
    output: Option<WorkerOutput>,
    in_flight: bool,
    #[cfg(test)]
    shutdown: bool,
}

struct WorkerShared {
    state: Mutex<WorkerState>,
    job_cv: Condvar,
    done_cv: Condvar,
}

struct CompositeWorker {
    /// Non-blocking gate so at most one caller dispatches to the background
    /// worker at a time; concurrent callers run inline immediately.
    dispatch: Mutex<()>,
    shared: Arc<WorkerShared>,
}

/// Ensures that even if the calling thread unwinds while a job is in flight,
/// any private key bytes produced by the worker are collected and dropped
/// (zeroized) before releasing `dispatch`.
struct InFlightGuard<'a> {
    shared: &'a WorkerShared,
    active: bool,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut state = lock_unpoisoned(&self.shared.state);
            while state.output.is_none() {
                state = wait_unpoisoned(&self.shared.done_cv, state);
            }
            drop(state.output.take());
            state.in_flight = false;
        }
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
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn execute_job(job: WorkerJob) -> WorkerOutput {
    match job {
        WorkerJob::ExpandMlDsa(seed) => {
            let result = MlDsaPrivate::from_seed(&seed);
            // Explicitly drop and zeroize the copied seed on the worker
            // immediately after expansion.
            drop(seed);
            WorkerOutput::MlDsa(result)
        }
        WorkerJob::GenerateEcdsa => WorkerOutput::Ecdsa(EcdsaPrivate::generate()),
        WorkerJob::GenerateExportableEcdsa => {
            WorkerOutput::ExportableEcdsa(generate_exportable_ecdsa())
        }
    }
}

fn worker_loop(shared: Arc<WorkerShared>) {
    loop {
        let job = {
            let mut state = lock_unpoisoned(&shared.state);
            loop {
                if let Some(job) = state.job.take() {
                    break job;
                }
                #[cfg(test)]
                if state.shutdown {
                    return;
                }
                state = wait_unpoisoned(&shared.job_cv, state);
            }
        };

        let output = match catch_unwind(AssertUnwindSafe(|| execute_job(job))) {
            Ok(out) => out,
            Err(_) => WorkerOutput::Panicked,
        };

        let mut state = lock_unpoisoned(&shared.state);
        state.output = Some(output);
        shared.done_cv.notify_one();
    }
}

struct WorkerPool {
    /// Warm-up gate: the first composite key operation runs inline so
    /// single-shot CLI invocations avoid probing `available_parallelism()` and
    /// spawning a persistent worker thread right before process exit.
    calls: AtomicUsize,
    worker: OnceLock<Option<CompositeWorker>>,
}

impl WorkerPool {
    const fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            worker: OnceLock::new(),
        }
    }

    fn should_use_worker(&self) -> bool {
        if self.calls.load(Ordering::Relaxed) >= 1 {
            return true;
        }
        self.calls.fetch_add(1, Ordering::Relaxed) >= 1
    }

    fn get_or_init_worker_with_cpus(
        &self,
        cpus_fn: impl FnOnce() -> usize,
    ) -> Option<&CompositeWorker> {
        self.worker
            .get_or_init(|| {
                if cpus_fn() <= 1 {
                    return None;
                }
                let shared = Arc::new(WorkerShared {
                    state: Mutex::new(WorkerState {
                        job: None,
                        output: None,
                        in_flight: false,
                        #[cfg(test)]
                        shutdown: false,
                    }),
                    job_cv: Condvar::new(),
                    done_cv: Condvar::new(),
                });
                let worker_shared = Arc::clone(&shared);
                let builder = thread::Builder::new().name("pqvcs-composite-key".to_owned());
                match builder.spawn(move || worker_loop(worker_shared)) {
                    Ok(_handle) => Some(CompositeWorker {
                        dispatch: Mutex::new(()),
                        shared,
                    }),
                    Err(_) => None,
                }
            })
            .as_ref()
    }

    fn dispatch_or_inline<C, R>(&self, job: WorkerJob, caller_fn: C) -> (WorkerOutput, R)
    where
        C: FnOnce() -> R,
    {
        self.dispatch_or_inline_with_cpus(job, caller_fn, || {
            thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1)
        })
    }

    fn dispatch_or_inline_with_cpus<C, R>(
        &self,
        job: WorkerJob,
        caller_fn: C,
        cpus_fn: impl FnOnce() -> usize,
    ) -> (WorkerOutput, R)
    where
        C: FnOnce() -> R,
    {
        if !self.should_use_worker() {
            return (execute_job(job), caller_fn());
        }
        let Some(worker) = self.get_or_init_worker_with_cpus(cpus_fn) else {
            return (execute_job(job), caller_fn());
        };
        let Ok(_dispatch_guard) = worker.dispatch.try_lock() else {
            return (execute_job(job), caller_fn());
        };

        let mut guard = InFlightGuard {
            shared: &worker.shared,
            active: false,
        };
        {
            let mut state = lock_unpoisoned(&worker.shared.state);
            if state.in_flight {
                drop(state);
                return (execute_job(job), caller_fn());
            }
            state.job = Some(job);
            state.output = None;
            state.in_flight = true;
            guard.active = true;
            worker.shared.job_cv.notify_one();
        }

        let caller_result = caller_fn();

        let worker_output = {
            let mut state = lock_unpoisoned(&worker.shared.state);
            while state.output.is_none() {
                state = wait_unpoisoned(&worker.shared.done_cv, state);
            }
            let output = state.output.take().unwrap_or(WorkerOutput::Panicked);
            state.in_flight = false;
            guard.active = false;
            output
        };

        (worker_output, caller_result)
    }
}

#[cfg(test)]
impl Drop for WorkerPool {
    fn drop(&mut self) {
        if let Some(Some(worker)) = self.worker.get() {
            let mut state = lock_unpoisoned(&worker.shared.state);
            state.shutdown = true;
            worker.shared.job_cv.notify_one();
        }
    }
}

static GLOBAL_POOL: WorkerPool = WorkerPool::new();

fn dispatch_or_inline<C, R>(job: WorkerJob, caller_fn: C) -> (WorkerOutput, R)
where
    C: FnOnce() -> R,
{
    GLOBAL_POOL.dispatch_or_inline(job, caller_fn)
}

/// Runs `MlDsaPrivate::from_seed` on the persistent worker while the calling
/// thread executes `caller_fn`.
pub(super) fn expand_mldsa_and_run<C, R>(
    seed: Zeroizing<[u8; MLDSA_SEED_LEN]>,
    caller_fn: C,
) -> (Result<MlDsaPrivate, KernelError>, R)
where
    C: FnOnce() -> R,
{
    let (output, caller_result) = dispatch_or_inline(WorkerJob::ExpandMlDsa(seed), caller_fn);
    let mldsa = match output {
        WorkerOutput::MlDsa(res) => res,
        _ => Err(KernelError::SecretKey("ML-DSA-87 seed rejected")),
    };
    (mldsa, caller_result)
}

/// Runs `EcdsaPrivate::generate` on the persistent worker while the calling
/// thread executes `caller_fn`.
pub(super) fn generate_ecdsa_and_run<C, R>(caller_fn: C) -> (Result<EcdsaPrivate, KernelError>, R)
where
    C: FnOnce() -> R,
{
    let (output, caller_result) = dispatch_or_inline(WorkerJob::GenerateEcdsa, caller_fn);
    let ecdsa = match output {
        WorkerOutput::Ecdsa(res) => res,
        _ => Err(KernelError::InvalidParams(
            "ECDSA P-384 key generation failed",
        )),
    };
    (ecdsa, caller_result)
}

/// Runs exportable ECDSA P-384 generation and RFC 5915 form export on the
/// persistent worker while the calling thread executes `caller_fn`.
pub(super) fn generate_exportable_ecdsa_and_run<C, R>(caller_fn: C) -> (ExportableEcdsaResult, R)
where
    C: FnOnce() -> R,
{
    let (output, caller_result) = dispatch_or_inline(WorkerJob::GenerateExportableEcdsa, caller_fn);
    let ecdsa = match output {
        WorkerOutput::ExportableEcdsa(res) => res,
        _ => Err(KernelError::InvalidParams(
            "ECDSA P-384 key generation failed",
        )),
    };
    (ecdsa, caller_result)
}

#[cfg(test)]
mod tests;
