//! `pqvcs-cli`: the `ord` command, M2's local daily driver.
//!
//! One module per concern, so each later task edits only its own files:
//! `main.rs` parses the arguments and dispatches to one function per command
//! in [`commands`]. Every hash, key and signature operation goes through
//! `pqvcs-kernel` (Requirement 1.7).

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

mod cli;
pub mod commands;
#[cfg(feature = "hosted-client")]
pub mod hosted_transport;
pub mod json;
pub(crate) mod op_resolve;
pub mod proof;
pub mod protected_compose;
pub(crate) mod rehearse;
pub mod revset;
mod signal;
pub mod term;
pub mod trust;
pub mod wc;

pub(crate) use pqvcs_cli_core::env;
pub(crate) use pqvcs_cli_core::executable;
pub(crate) use pqvcs_cli_core::helpers;
pub(crate) use pqvcs_cli_core::temp_name;
#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_core::test_env;
pub use pqvcs_cli_core::{display, error, keys, ops, prefs, repo};
pub use pqvcs_cli_git::{git, hooks};

pub use cli::run_binary;
pub use error::CliError;

#[cfg(all(test, unix))]
pub(crate) use pqvcs_cli_core::mkfifo_for_test;
