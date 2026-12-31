//! `pqvcs-server-admission`: Sans-I/O server admission, object transfer, status routing, fault runners and release closure.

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

#[cfg(test)]
mod batch_writers_tests;
mod checkpoint_common;
pub mod cli_parity;
pub mod closure_checkpoint;
pub mod delivery_predicate;
pub mod group_install;
pub mod history_checker;
pub mod idempotent_status;
pub mod landing_status_routing;
pub mod measurement_checkpoint;
pub mod object_transfer;
pub mod pause_recovery;
pub mod protected_admission;
pub mod real_crash_matrix;
pub mod real_os_fault_runner;
pub mod real_process_recorder;
pub mod sealed_install;
pub mod sealed_recovery;
pub mod status_mapping;
pub mod trace_oracle;
pub mod windows_history_matrix;
