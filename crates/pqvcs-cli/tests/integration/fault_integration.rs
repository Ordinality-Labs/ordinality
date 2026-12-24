//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
use pqvcs_cli_test_support::common;
mod export_fault_env;
mod prop_checkout_safety;
