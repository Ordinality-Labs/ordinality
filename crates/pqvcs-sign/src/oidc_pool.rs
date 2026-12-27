//! Bounded persistent worker pool for overlapping independent OIDC attestation
//! signature checks (`rfc3161` TSA CMS verification, composite ephemeral-key
//! binding verification, and cached-JWKS JWT verification).
//!
//! Uses only safe Rust (`#![forbid(unsafe_code)]`) and standard library
//! synchronization primitives. Spawns at most 2 background worker threads
//! (`available_parallelism().min(3) - 1`, zero on single-core hosts).

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use crate::oidc::{JwtVerifyErr, OfflineJwks, ParsedJwt};
use crate::rfc3161::{
    verify_parsed_rfc3161_timestamp, ParsedRfc3161Token, TrustedTsaKeys, VerifiedRfc3161Timestamp,
};

struct TsaJobInput {
    parsed: ParsedRfc3161Token,
    expected_timestamped_data: Vec<u8>,
    trusted_keys: Arc<TrustedTsaKeys>,
}

struct JwtJobInput {
    jwks: Arc<OfflineJwks>,
    jwt: Arc<ParsedJwt>,
}

enum JobState<In, Out> {
    Pending(In),
    Running,
    Done(Out),
}

struct JobSlot<In, Out> {
    state: Mutex<JobState<In, Out>>,
    done: Condvar,
}

impl<In, Out> JobSlot<In, Out> {
    fn new(input: In) -> Self {
        Self {
            state: Mutex::new(JobState::Pending(input)),
            done: Condvar::new(),
        }
    }

    fn claim(&self) -> Option<In> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if matches!(*guard, JobState::Pending(_)) {
            let prev = std::mem::replace(&mut *guard, JobState::Running);
            if let JobState::Pending(input) = prev {
                return Some(input);
            }
        }
        None
    }

    fn complete(&self, out: Out) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = JobState::Done(out);
        self.done.notify_one();
    }

    fn wait_or_run<F: FnOnce(In) -> Out>(&self, run: F) -> Out {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            match std::mem::replace(&mut *guard, JobState::Running) {
                JobState::Pending(input) => {
                    drop(guard);
                    return run(input);
                }
                JobState::Done(out) => return out,
                JobState::Running => {
                    guard = match self.done.wait(guard) {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                }
            }
        }
    }
}

enum PoolJob {
    Tsa(Arc<JobSlot<TsaJobInput, Result<VerifiedRfc3161Timestamp, String>>>),
    Jwt(Arc<JobSlot<JwtJobInput, Result<(), JwtVerifyErr>>>),
}

impl PoolJob {
    fn execute(self) {
        match self {
            Self::Tsa(slot) => {
                if let Some(input) = slot.claim() {
                    let result = verify_parsed_rfc3161_timestamp(
                        &input.parsed,
                        &input.expected_timestamped_data,
                        &input.trusted_keys,
                    );
                    drop(input);
                    slot.complete(result);
                }
            }
            Self::Jwt(slot) => {
                if let Some(input) = slot.claim() {
                    let result = input.jwks.verify_jwt_classified(&input.jwt);
                    drop(input);
                    slot.complete(result);
                }
            }
        }
    }
}

/// Handle to an in-flight TSA verification job on [`OidcVerifyPool`].
pub(crate) struct TsaJobHandle {
    slot: Arc<JobSlot<TsaJobInput, Result<VerifiedRfc3161Timestamp, String>>>,
}

impl fmt::Debug for TsaJobHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsaJobHandle").finish_non_exhaustive()
    }
}

impl TsaJobHandle {
    /// Waits for the TSA verification result, executing the job inline on the
    /// calling thread if no background worker has claimed it yet.
    pub(crate) fn wait(self) -> Result<VerifiedRfc3161Timestamp, String> {
        self.slot.wait_or_run(|input| {
            verify_parsed_rfc3161_timestamp(
                &input.parsed,
                &input.expected_timestamped_data,
                &input.trusted_keys,
            )
        })
    }
}

/// Handle to an in-flight cached-JWKS JWT verification job on [`OidcVerifyPool`].
pub(crate) struct JwtJobHandle {
    slot: Arc<JobSlot<JwtJobInput, Result<(), JwtVerifyErr>>>,
}

impl fmt::Debug for JwtJobHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtJobHandle").finish_non_exhaustive()
    }
}

impl JwtJobHandle {
    /// Waits for the cached-JWKS JWT verification result, executing the job
    /// inline on the calling thread if no background worker has claimed it yet.
    pub(crate) fn wait(self) -> Result<(), JwtVerifyErr> {
        self.slot
            .wait_or_run(|input| input.jwks.verify_jwt_classified(&input.jwt))
    }
}

struct PoolQueue {
    jobs: VecDeque<PoolJob>,
    shutdown: bool,
}

struct PoolShared {
    queue: Mutex<PoolQueue>,
    cv: Condvar,
}

fn worker_loop(shared: Arc<PoolShared>) {
    loop {
        let job = {
            let mut state = match shared.queue.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            loop {
                if let Some(job) = state.jobs.pop_front() {
                    break Some(job);
                }
                if state.shutdown {
                    break None;
                }
                state = match shared.cv.wait(state) {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        };
        let Some(job) = job else {
            return;
        };
        job.execute();
    }
}

/// Bounded persistent worker pool for OIDC attestation verification.
///
/// Spawns up to `available_parallelism().min(3) - 1` background threads
/// (0 on single-core hosts, 1 on dual-core hosts, 2 on 3+ core hosts).
#[doc(hidden)]
pub struct OidcVerifyPool {
    bg_workers: usize,
    shared: Arc<PoolShared>,
    handles: Mutex<Vec<JoinHandle<()>>>,
    dispatches: AtomicUsize,
}

impl fmt::Debug for OidcVerifyPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcVerifyPool")
            .field("bg_workers", &self.bg_workers)
            .finish_non_exhaustive()
    }
}

impl OidcVerifyPool {
    /// Returns the process-global bounded persistent OIDC verification pool.
    #[doc(hidden)]
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<OidcVerifyPool> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            let cpus = thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1);
            Self::new(cpus.min(3).saturating_sub(1))
        })
    }

    /// Creates a bounded persistent pool with up to `max_bg_workers`
    /// background threads (clamped to `0..=2`).
    #[doc(hidden)]
    pub fn new(max_bg_workers: usize) -> Self {
        let target_bg = max_bg_workers.min(2);
        let shared = Arc::new(PoolShared {
            queue: Mutex::new(PoolQueue {
                jobs: VecDeque::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
        });

        let mut handles = Vec::with_capacity(target_bg);
        for index in 0..target_bg {
            let shared_clone = Arc::clone(&shared);
            let builder = thread::Builder::new().name(format!("pqvcs-oidc-{index}"));
            match builder.spawn(move || worker_loop(shared_clone)) {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        let actual_bg = handles.len();
        Self {
            bg_workers: actual_bg,
            shared,
            handles: Mutex::new(handles),
            dispatches: AtomicUsize::new(0),
        }
    }

    /// Number of active background worker threads (0 on single-core hosts,
    /// at most 2 on multi-core hosts).
    pub(crate) const fn bg_workers(&self) -> usize {
        self.bg_workers
    }

    /// Submits a parsed RFC 3161 TSA verification job to the pool.
    pub(crate) fn submit_tsa(
        &self,
        parsed: ParsedRfc3161Token,
        expected_timestamped_data: Vec<u8>,
        trusted_keys: Arc<TrustedTsaKeys>,
    ) -> TsaJobHandle {
        let slot = Arc::new(JobSlot::new(TsaJobInput {
            parsed,
            expected_timestamped_data,
            trusted_keys,
        }));
        self.enqueue(PoolJob::Tsa(Arc::clone(&slot)));
        TsaJobHandle { slot }
    }

    /// Submits a cached-JWKS JWT verification job to the pool.
    pub(crate) fn submit_jwt(&self, jwks: Arc<OfflineJwks>, jwt: Arc<ParsedJwt>) -> JwtJobHandle {
        let slot = Arc::new(JobSlot::new(JwtJobInput { jwks, jwt }));
        self.enqueue(PoolJob::Jwt(Arc::clone(&slot)));
        JwtJobHandle { slot }
    }

    /// Submits both a TSA verification job and a cached-JWKS JWT verification
    /// job under a single queue lock and wakes both background workers at once.
    pub(crate) fn submit_tsa_and_jwt(
        &self,
        parsed: ParsedRfc3161Token,
        expected_timestamped_data: Vec<u8>,
        trusted_keys: Arc<TrustedTsaKeys>,
        jwks: Arc<OfflineJwks>,
        jwt: Arc<ParsedJwt>,
    ) -> (TsaJobHandle, JwtJobHandle) {
        let tsa_slot = Arc::new(JobSlot::new(TsaJobInput {
            parsed,
            expected_timestamped_data,
            trusted_keys,
        }));
        let jwt_slot = Arc::new(JobSlot::new(JwtJobInput { jwks, jwt }));
        self.dispatches.fetch_add(2, Ordering::Relaxed);
        {
            let mut state = match self.shared.queue.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.jobs.push_back(PoolJob::Tsa(Arc::clone(&tsa_slot)));
            state.jobs.push_back(PoolJob::Jwt(Arc::clone(&jwt_slot)));
        }
        self.shared.cv.notify_all();
        (
            TsaJobHandle { slot: tsa_slot },
            JwtJobHandle { slot: jwt_slot },
        )
    }

    fn enqueue(&self, job: PoolJob) {
        self.dispatches.fetch_add(1, Ordering::Relaxed);
        {
            let mut state = match self.shared.queue.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.jobs.push_back(job);
        }
        self.shared.cv.notify_one();
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn dispatch_count(&self) -> usize {
        self.dispatches.load(Ordering::Relaxed)
    }
}

impl Drop for OidcVerifyPool {
    fn drop(&mut self) {
        {
            let mut state = match self.shared.queue.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.shutdown = true;
        }
        self.shared.cv.notify_all();
        let handles = match self.handles.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for handle in handles {
            let _ = handle.join();
        }
    }
}
