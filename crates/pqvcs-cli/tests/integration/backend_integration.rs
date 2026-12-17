//! Signature-backend integration tests for `pqvcs-cli`.
//!
//! Runs in both default workspace tests and the `--no-default-features`
//! interim-backend qualification lane.

#[path = "cli_agent.rs"]
mod backend_agent;
mod backend_prop_agent;
mod backend_prop_no_panic;
mod backend_verify;
mod cli_backend_smoke;
#[path = "../common/mod.rs"]
mod common;
