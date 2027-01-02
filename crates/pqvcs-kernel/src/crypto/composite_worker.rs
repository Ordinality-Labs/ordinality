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

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, ParsedPublicKey, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1,
};
use zeroize::Zeroizing;

use super::keys::{EcdsaPrivate, MlDsaPrivate, ECDSA_P384_PUBLIC_KEY_LEN, MLDSA_SEED_LEN};
use super::secret::{generate_exportable_ecdsa, ECDSA_FORM_LEN};
use super::sign::{COMPOSITE_MESSAGE_LEN, MAX_ECDSA_P384_DER_LEN};
use crate::error::{KernelError, SigError};

type ExportableEcdsaResult = Result<(EcdsaPrivate, Zeroizing<[u8; ECDSA_FORM_LEN]>), KernelError>;

/// Bounded stack-allocated ECDSA P-384 DER signature (`<= 104` bytes), avoiding
/// heap allocations when passing signatures to or from `composite_worker`.
#[derive(Clone, Copy)]
pub(super) struct EcdsaDerSig {
    bytes: [u8; MAX_ECDSA_P384_DER_LEN],
    len: u8,
}

impl EcdsaDerSig {
    pub(super) fn from_slice(slice: &[u8]) -> Option<Self> {
        let len = u8::try_from(slice.len()).ok()?;
        if slice.len() > MAX_ECDSA_P384_DER_LEN {
            return None;
        }
        let mut bytes = [0u8; MAX_ECDSA_P384_DER_LEN];
        let (dst, _) = bytes.split_at_mut(slice.len());
        dst.copy_from_slice(slice);
        Some(Self { bytes, len })
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        let len = usize::from(self.len);
        self.bytes.get(..len).unwrap_or(&[])
    }
}

enum WorkerJob {
    ExpandMlDsa(Zeroizing<[u8; MLDSA_SEED_LEN]>),
    GenerateEcdsa,
    GenerateExportableEcdsa,
    SignEcdsa {
        key: Arc<EcdsaKeyPair>,
        msg: [u8; COMPOSITE_MESSAGE_LEN],
    },
    VerifyUnparsedEcdsa {
        pk: [u8; ECDSA_P384_PUBLIC_KEY_LEN],
        msg: [u8; COMPOSITE_MESSAGE_LEN],
        sig: EcdsaDerSig,
    },
    VerifyParsedEcdsa {
        pk: Arc<ParsedPublicKey>,
        msg: [u8; COMPOSITE_MESSAGE_LEN],
        sig: EcdsaDerSig,
    },
}

enum WorkerOutput {
    MlDsa(Result<MlDsaPrivate, KernelError>),
    Ecdsa(Result<EcdsaPrivate, KernelError>),
    ExportableEcdsa(ExportableEcdsaResult),
    EcdsaSign(Result<EcdsaDerSig, KernelError>),
    EcdsaVerify(Result<(), SigError>),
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
        WorkerJob::SignEcdsa { key, msg } => {
            let result = key
                .sign(&SystemRandom::new(), &msg)
                .ok()
                .and_then(|sig| EcdsaDerSig::from_slice(sig.as_ref()))
                .ok_or(KernelError::InvalidParams("ECDSA P-384 signing failed"));
            WorkerOutput::EcdsaSign(result)
        }
        WorkerJob::VerifyUnparsedEcdsa { pk, msg, sig } => {
            let result = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, pk)
                .verify(&msg, sig.as_bytes())
                .map_err(|_| SigError::EcdsaFailed);
            WorkerOutput::EcdsaVerify(result)
        }
        WorkerJob::VerifyParsedEcdsa { pk, msg, sig } => {
            let result = pk
                .verify_sig(&msg, sig.as_bytes())
                .map_err(|_| SigError::EcdsaFailed);
            WorkerOutput::EcdsaVerify(result)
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

/// Number of composite operations executed inline before probing
/// `available_parallelism()` and lazily spawning the persistent worker thread.
///
/// Three inline calls cover a full single-shot CLI signing lifecycle on the
/// main thread: composite key expansion (`SecretKey::key_pair`), signing
/// (`KeyPair::sign_as`), and Requirement 8.6 self-verification
/// (`ParsedVerifyKey::verify_signature_bytes`). Starting on the fourth call,
/// sustained multi-operation workloads initialize and reuse the worker.
const WORKER_WARMUP_INLINE_CALLS: usize = 3;

struct WorkerPool {
    /// Warm-up gate: the first [`WORKER_WARMUP_INLINE_CALLS`] (3) composite
    /// operations run inline so single-shot CLI signing invocations—key
    /// expansion (`SecretKey::key_pair`), signing (`KeyPair::sign_as`), and
    /// Requirement 8.6 self-verification
    /// (`ParsedVerifyKey::verify_signature_bytes`)—avoid probing
    /// `available_parallelism()` and spawning a persistent worker thread right
    /// before process exit.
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
        if self.calls.load(Ordering::Relaxed) >= WORKER_WARMUP_INLINE_CALLS {
            return true;
        }
        self.calls.fetch_add(1, Ordering::Relaxed) >= WORKER_WARMUP_INLINE_CALLS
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

#[cfg(test)]
struct TestPoolHook {
    pool: Arc<WorkerPool>,
    cpu_probes: Arc<AtomicUsize>,
}

#[cfg(test)]
thread_local! {
    static TEST_POOL_OVERRIDE: std::cell::RefCell<Option<TestPoolHook>> =
        const { std::cell::RefCell::new(None) };
}

fn dispatch_or_inline<C, R>(job: WorkerJob, caller_fn: C) -> (WorkerOutput, R)
where
    C: FnOnce() -> R,
{
    #[cfg(test)]
    if let Some((pool, cpu_probes)) = TEST_POOL_OVERRIDE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|h| (Arc::clone(&h.pool), Arc::clone(&h.cpu_probes)))
    }) {
        return pool.dispatch_or_inline_with_cpus(job, caller_fn, || {
            cpu_probes.fetch_add(1, Ordering::Relaxed);
            2
        });
    }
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

/// Runs ECDSA P-384 signing on the persistent worker while the calling thread
/// executes `caller_fn`.
pub(super) fn sign_ecdsa_and_run<C, R>(
    key: Arc<EcdsaKeyPair>,
    msg: [u8; COMPOSITE_MESSAGE_LEN],
    caller_fn: C,
) -> (Result<EcdsaDerSig, KernelError>, R)
where
    C: FnOnce() -> R,
{
    let (output, caller_result) = dispatch_or_inline(WorkerJob::SignEcdsa { key, msg }, caller_fn);
    let ecdsa = match output {
        WorkerOutput::EcdsaSign(res) => res,
        _ => Err(KernelError::InvalidParams("ECDSA P-384 signing failed")),
    };
    (ecdsa, caller_result)
}

/// Runs unparsed ECDSA P-384 verification on the persistent worker while the
/// calling thread executes `caller_fn`.
pub(super) fn verify_unparsed_ecdsa_and_run<C, R>(
    pk: [u8; ECDSA_P384_PUBLIC_KEY_LEN],
    msg: [u8; COMPOSITE_MESSAGE_LEN],
    sig: EcdsaDerSig,
    caller_fn: C,
) -> (Result<(), SigError>, R)
where
    C: FnOnce() -> R,
{
    let (output, caller_result) =
        dispatch_or_inline(WorkerJob::VerifyUnparsedEcdsa { pk, msg, sig }, caller_fn);
    let ecdsa = match output {
        WorkerOutput::EcdsaVerify(res) => res,
        _ => Err(SigError::EcdsaFailed),
    };
    (ecdsa, caller_result)
}

/// Runs cached-key ECDSA P-384 verification on the persistent worker while the
/// calling thread executes `caller_fn`.
pub(super) fn verify_parsed_ecdsa_and_run<C, R>(
    pk: Arc<ParsedPublicKey>,
    msg: [u8; COMPOSITE_MESSAGE_LEN],
    sig: EcdsaDerSig,
    caller_fn: C,
) -> (Result<(), SigError>, R)
where
    C: FnOnce() -> R,
{
    let (output, caller_result) =
        dispatch_or_inline(WorkerJob::VerifyParsedEcdsa { pk, msg, sig }, caller_fn);
    let ecdsa = match output {
        WorkerOutput::EcdsaVerify(res) => res,
        _ => Err(SigError::EcdsaFailed),
    };
    (ecdsa, caller_result)
}

#[cfg(test)]
mod tests;
