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
pub mod json;
pub(crate) mod op_resolve;
pub mod proof;
pub(crate) mod rehearse;
mod signal;
pub mod term;
pub mod trust;

pub use pqvcs_cli_core::bridge_context;
pub use pqvcs_cli_core::display;
pub(crate) use pqvcs_cli_core::env;
pub use pqvcs_cli_core::error;
pub(crate) use pqvcs_cli_core::executable;
pub use pqvcs_cli_core::git;
pub(crate) use pqvcs_cli_core::helpers;
pub use pqvcs_cli_core::hooks;
pub use pqvcs_cli_core::keys;
pub use pqvcs_cli_core::ops;
pub use pqvcs_cli_core::prefs;
pub use pqvcs_cli_core::protected_compose;
pub use pqvcs_cli_core::repo;
pub use pqvcs_cli_core::revset;
pub(crate) use pqvcs_cli_core::temp_name;
#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_core::test_env;
pub(crate) use pqvcs_cli_core::tree_path;
pub use pqvcs_cli_core::wc;

pub use cli::run_binary;
pub use pqvcs_cli_core::CliError;

#[cfg(all(test, unix))]
pub(crate) fn mkfifo_for_test(path: &std::path::Path, mode: &str) {
    let status = std::process::Command::new("mkfifo")
        .args(["-m", mode])
        .arg(path)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}
