//! `pqvcs-server-sim-helper`: dev-only real-OS filesystem adapter, deterministic
//! scenario/matrix helpers, and `real_os_sim_helper` child-process binary for
//! `pqvcs-server-sim` recovery tests.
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
compile_error!(
    "pqvcs-server-sim-helper is dev-only and must never be compiled into a release build"
);

pub mod real_os_scenario;
pub mod real_process_matrix;
pub mod realfs;

pub use realfs::{RealFs, RealFsArtifactScan};
