//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
// This crate uses a subset of `common`; `cli_core_integration` checks the full module.
#[allow(dead_code)]
mod common;
mod export_fault_env;
mod ops_checkpoint_fault;
mod prop_checkout_safety;
