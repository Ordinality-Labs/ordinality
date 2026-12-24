//! `pqvcs-server-governance`: Sans-I/O server governance workflows: reviews, carry-forward, holds, conflict resolution, detectors and harnesses.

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
#![warn(missing_docs, missing_debug_implementations, unreachable_pub)]

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod carry_forward;
pub mod client_freshness;
pub mod closed_run_admission;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod conflict_resolution;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod detector_engine;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod detector_promotion;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod detector_provider_adapter;
pub mod differential_harness;
pub mod earliest_error;
pub mod enrollment_notices;
pub mod evidence_operations_checkpoint;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod hold_lifecycle;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod intent_binding;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod legacy_fence;
pub mod local_agent_environment;
pub mod machine;
pub mod merge_record;
pub mod merge_resolution;
pub mod observed_run_recorder;
pub mod personal_recovery;
pub mod preseal;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod quarantine_triggers;
pub mod request_auth;
pub mod request_index;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod review_admission;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod run_terminal;
pub mod signed_rule_loader;
pub mod tier2_replay;
