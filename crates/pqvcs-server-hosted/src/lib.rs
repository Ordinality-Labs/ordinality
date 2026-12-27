//! `pqvcs-server-hosted`: Sans-I/O server hosted facade.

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

pub use pqvcs_server_hosted_runtime::{hosted_archive, hosted_exit, hosted_review, hosted_scope};

pub use pqvcs_server_hosted_lifecycle::{
    artifact_export, artifact_ingest, artifact_warm, client_land_sync, closure_backup,
    conditional_strict_adapter, default_root_signer, enrollment_pins, export_parity, http_export,
    monitor_f3, operations_guide, physical_disposal, release_closure, release_monotonicity,
    root_operation_recovery, stop_observation, strict_readiness, tombstones,
};

pub use pqvcs_server_hosted_types::{git_closure_privacy, prepare, stop_priority};
