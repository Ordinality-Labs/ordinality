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
pub mod display;
pub(crate) mod env;
pub mod error;
pub(crate) mod executable;
pub mod git;
pub(crate) mod helpers;
pub mod hooks;
pub mod json;
pub mod keys;
pub(crate) mod op_resolve;
pub mod ops;
pub mod prefs;
pub mod proof;
pub mod protected_compose;
pub(crate) mod rehearse;
pub mod repo;
pub mod revset;
mod signal;
pub(crate) mod temp_name;
pub mod term;
pub mod trust;
#[cfg(any(test, debug_assertions))]
pub mod test_env {
    //! Thread-local environment overrides for isolated tests.

    pub use crate::env::{apply_to_command, EnvGuard};
}
#[cfg(feature = "hosted-client")]
pub mod hosted_transport;
pub mod wc;
#[cfg(windows)]
mod windows_owner;

pub use cli::run_binary;
pub use error::CliError;

#[cfg(all(test, unix))]
pub(crate) fn mkfifo_for_test(path: &std::path::Path, mode: &str) {
    let status = std::process::Command::new("mkfifo")
        .args(["-m", mode])
        .arg(path)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}
