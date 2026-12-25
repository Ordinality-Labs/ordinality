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
        clippy::unimplemented,
        clippy::print_stdout
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

mod cli;
pub mod commands;
mod console;
pub(crate) mod diff_search;
pub(crate) mod forge;
pub mod json;
pub(crate) mod op_resolve;
pub mod proof;
pub(crate) mod rehearse;
pub mod revset;
mod signal;
pub(crate) mod term;
pub(crate) mod trust;
pub mod wc;

pub use pqvcs_cli_core::diag;
pub use pqvcs_cli_core::display;
pub(crate) use pqvcs_cli_core::env;
pub use pqvcs_cli_core::error;
pub(crate) use pqvcs_cli_core::executable;
pub use pqvcs_cli_core::head;
pub(crate) use pqvcs_cli_core::helpers;
pub use pqvcs_cli_core::keys;
pub use pqvcs_cli_core::ops;
pub use pqvcs_cli_core::prefs;
pub(crate) use pqvcs_cli_core::protected_compose;
pub use pqvcs_cli_core::repo;
pub(crate) use pqvcs_cli_core::temp_name;
#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_core::test_env;
#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_core::test_tmp;
pub(crate) use pqvcs_cli_core::tree_path;
pub use pqvcs_cli_git::git;
pub(crate) use pqvcs_cli_git::{bridge_context, hooks};

pub use cli::{run_binary, run_in_process, InProcessOutput};
pub use pqvcs_cli_core::{CliDiagnostic, CliError};

#[cfg(all(test, unix))]
pub(crate) use pqvcs_cli_core::mkfifo_for_test;
