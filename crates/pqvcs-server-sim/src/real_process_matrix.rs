//! Deterministic real-process history-matrix scenario shared by helper and verifier tests.
//!
//! Re-exports the `StorageFs`-generic matrix helpers from `pqvcs-server-sim-helper`.

pub use pqvcs_server_sim_helper::real_process_matrix::{
    capture_matrix_case_complete, capture_restart_fault_recovery, capture_restart_fault_writer,
    capture_restart_fault_writer_prefix, capture_restart_fault_writer_suffix, matrix_limits,
    matrix_metadata, matrix_paths,
};
