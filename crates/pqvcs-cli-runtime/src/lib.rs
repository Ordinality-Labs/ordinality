//! `pqvcs-cli-runtime`: shared zero-git runtime primitives for `pqvcs-cli`
//! (`json`, `term`, `trust`, `op_resolve`, `run_context`).

// No panics on input data (Requirements 1.2, 18.2). Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod cli_args;
mod commands;
mod console;
#[cfg(test)]
mod console_tests;
#[cfg(test)]
mod format_doc_m2_trust_tests;
pub mod json;
#[cfg(test)]
mod json_tests;
pub use commands::message;
#[cfg(test)]
mod non_interactive_guards_tests;
pub mod op_resolve;
#[cfg(test)]
mod op_resolve_tests;
pub mod remote_gate;
pub mod run_context;
#[cfg(test)]
mod run_context_cache_tests;
#[cfg(test)]
mod run_context_interactive_tests;
pub mod term;
pub mod trust;
pub mod trust_anchors;
#[cfg(test)]
mod trust_anchors_tests;
pub mod trust_manifest;

pub use console::{enable_stderr_vt, enable_stdout_vt, VtEnableResult};
pub use remote_gate::RemoteActionApproval;
pub use run_context::{OutputBuffer, RunContext};

pub(crate) use pqvcs_cli_core::display;
pub(crate) use pqvcs_cli_core::env;
pub(crate) use pqvcs_cli_core::error;
pub(crate) use pqvcs_cli_core::executable;
pub(crate) use pqvcs_cli_core::helpers;
pub(crate) use pqvcs_cli_core::keys;
pub(crate) use pqvcs_cli_core::ops;
pub(crate) use pqvcs_cli_core::repo;
pub(crate) use pqvcs_cli_core::CliError;
