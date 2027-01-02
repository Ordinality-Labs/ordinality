//! `pqvcs-server-sim-fs`: dev-only deterministic in-memory and crash-aware
//! filesystem simulators shared by `pqvcs-server-sim` and
//! `pqvcs-server-sim-test-support`.
//!
//! This crate is never a normal dependency of production crates.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(not(debug_assertions))]
compile_error!("pqvcs-server-sim-fs is dev-only and must never be compiled into a release build");

pub mod simfs;
pub mod storage;

pub use simfs::{
    CrashMode, CrashPlan, CrashPlanError, CrashPosition, CrashRun, SimFs, SimFsFileState,
};
pub use storage::{SimStorageCounts, SimStorageFs, SimStorageOperation};
