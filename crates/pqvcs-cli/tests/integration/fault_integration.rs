//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
mod export_fault_env;
mod prop_checkout_safety;
mod same_tree_fast_checkout;
