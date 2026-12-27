//! `pqvcs-server-hosted-lifecycle`: Sans-I/O server hosted lifecycle: artifact ingest/export, backup, disposal, tombstones and stop observation.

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

pub mod artifact_export;
pub mod artifact_ingest;
pub mod artifact_warm;
pub mod client_land_sync;
pub mod closure_backup;
pub mod conditional_strict_adapter;
pub mod default_root_signer;
pub mod enrollment_pins;
pub mod export_parity;
pub mod http_export;
pub mod monitor_f3;
pub mod operations_guide;
pub mod physical_disposal;
pub mod release_closure;
pub mod release_monotonicity;
pub mod root_operation_recovery;
pub mod stop_observation;
pub mod strict_readiness;
pub mod tombstones;
