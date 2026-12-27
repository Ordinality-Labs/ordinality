//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Hosted in a thin test-only crate so Clippy Pass 2 (`fault-injection`) lints
//! only `pqvcs-cli-wc`, `pqvcs-cli-git`, and `fault_integration` without
//! re-checking unrelated CLI command crates.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
mod export_fault_env;
mod prop_checkout_safety;
mod support;
