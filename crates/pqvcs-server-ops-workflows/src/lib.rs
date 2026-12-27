//! `pqvcs-server-ops-workflows`: Sans-I/O server workflow operations: checkpoints, CI, quota, scan, scheduler and unpublished work.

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
#![warn(missing_docs, missing_debug_implementations, unreachable_pub)]

pub mod check_stmt;
#[doc(hidden)]
pub mod checkpoint_validation;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod ci_coordinator;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod ci_retries;
pub mod conditional_companion;
pub mod evidence_manifest;
pub mod fork_evidence;
pub mod history_horizon;
pub mod hold_subject;
pub mod intent;
pub mod log_bootstrap;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod m8_cutover;
pub mod monitor_state;
pub mod operations_automation;
pub mod persistence_checkpoint;
pub mod profile_promotion;
pub mod protected_admission_checkpoint;
pub mod quota;
pub mod reserved;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod reserved_checkpoint;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod reserved_hash;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod reserved_work;
pub mod rule_manifest;
pub mod scan_evidence;
pub mod scan_input;
pub mod scheduler;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod transport_negotiation;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod trusted_workflow;
pub mod unpublished_work;
