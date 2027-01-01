//! Signature-backend integration tests for `pqvcs-cli`.
//!
//! Runs in both default workspace tests and the `--no-default-features`
//! interim-backend qualification lane.

mod backend_agent;
mod backend_agent_scope;
#[cfg(unix)]
mod backend_agent_signals;
mod backend_agent_timeout_revert;
mod backend_agent_watch_and_gates;
mod backend_multi_workspace_supervision;
mod backend_ops;
mod backend_prop_agent;
mod backend_prop_no_panic;
mod backend_revset;
mod backend_verify;
mod cli_backend_smoke;
mod in_process_runner;
#[cfg(unix)]
mod unix_signal;
