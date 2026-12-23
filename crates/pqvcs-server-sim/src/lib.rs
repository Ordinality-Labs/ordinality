//! `pqvcs-server-sim`: dev-only deterministic adapters for `pqvcs-server-core`.
//!
//! The crate is never a normal dependency of production crates. Its signing
//! bytes are deterministic test artifacts, not cryptographic signatures; the
//! value of the crate is that it exercises the exact same typed traits,
//! idempotency rules, storage preconditions and refusal ordering that real
//! adapters must implement.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(not(debug_assertions))]
compile_error!("pqvcs-server-sim is dev-only and must never be compiled into a release build");

pub mod archive;
pub mod boundary;
pub mod netfault;
pub mod real_os_scenario;
pub mod real_process_matrix;
pub mod realfs;
pub mod scheduler;
pub mod seams;
pub mod signing;
pub mod simfs;
pub mod storage;
#[cfg(all(debug_assertions, feature = "test-utils"))]
#[doc(hidden)]
pub mod test_common;

pub use archive::{SimArchiveCounts, SimArchiveOperation, SimArchiveStore};
pub use boundary::{
    AdapterConfiguration, HardwareAttestation, RealAdapterBoundary, RealAdapterPolicy,
};
pub use realfs::{RealFs, RealFsArtifactScan};
pub use scheduler::SimScheduler;
pub use seams::{
    SimClock, SimCoreSeams, SimEntropy, SimSeams, SimSignerSeams, SimTransport, SimTransportRecord,
};
pub use signing::{SimLogBackend, SimLogSigner, SimRootBackend, SimRootSignerV2, SimSignScript};
pub use simfs::{
    CrashMode, CrashPlan, CrashPlanError, CrashPosition, CrashRun, SimFs, SimFsFileState,
};
pub use storage::{SimStorageCounts, SimStorageFs, SimStorageOperation};
