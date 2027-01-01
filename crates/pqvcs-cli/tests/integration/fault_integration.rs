//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Active in debug builds (`debug_assertions`) and builds with the
//! `fault-injection` feature.

mod backend_prop_git_crash;
mod export_fault_env;
mod op_restore_fault;
mod prop_checkout_safety;
