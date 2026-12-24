//! Signature-backend integration tests for `pqvcs-cli`.
//!
//! Runs in both default workspace tests and the `--no-default-features`
//! interim-backend qualification lane.

mod backend_agent;
mod backend_agent_scope;
mod backend_ops;
mod backend_prop_agent;
mod backend_prop_no_panic;
mod backend_revset;
mod backend_verify;
mod cli_backend_smoke;
use pqvcs_cli_test_support::common;
mod verify_helpers;
