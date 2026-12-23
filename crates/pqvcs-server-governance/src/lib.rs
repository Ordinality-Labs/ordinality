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
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod carry_forward;
pub mod client_freshness;
pub mod closed_run_admission;
pub mod conflict_resolution;
pub mod detector_engine;
pub mod detector_promotion;
pub mod detector_provider_adapter;
pub mod differential_harness;
pub mod earliest_error;
pub mod enrollment_notices;
pub mod evidence_operations_checkpoint;
pub mod hold_lifecycle;
pub mod intent_binding;
pub mod legacy_fence;
pub mod local_agent_environment;
pub mod machine;
pub mod merge_record;
pub mod merge_resolution;
pub mod observed_run_recorder;
pub mod personal_recovery;
pub mod preseal;
pub mod quarantine_triggers;
pub mod request_auth;
pub mod request_index;
pub mod review_admission;
pub mod run_terminal;
pub mod signed_rule_loader;
pub mod tier2_replay;
