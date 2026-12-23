//! Signature-backend integration tests for `pqvcs-cli`.
//!
//! Runs in both default workspace tests and the `--no-default-features`
//! interim-backend qualification lane.

mod backend_agent;
mod backend_agent_unit;
mod backend_ops;
mod backend_prop_agent;
mod backend_prop_no_panic;
mod backend_revset;
mod backend_revset_unit;
mod backend_verify;
mod cli_backend_smoke;
// This crate uses a subset of `common`; `cli_core_integration` checks the full module.
#[allow(dead_code)]
mod common;
