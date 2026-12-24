//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
// This crate uses a subset of `common`; `cli_core_integration` checks the full module.
#[allow(dead_code)]
mod common;
mod export_fault_env;
mod fault_workspace_crash;
mod prop_checkout_safety;
