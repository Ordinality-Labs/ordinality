//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
mod export_fault_env;
mod export_fault_rollback;
mod in_process_runner;
mod op_restore_fault;
mod prop_checkout_safety;
