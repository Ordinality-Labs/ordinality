//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
#[path = "../common/mod.rs"]
mod common;
mod export_fault_env;
mod prop_checkout_safety;
