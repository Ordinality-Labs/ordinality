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

pub mod commands;
pub mod display;
pub(crate) mod env;
pub mod error;
pub mod git;
pub mod json;
pub mod keys;
pub mod ops;
pub mod proof;
pub mod repo;
pub mod revset;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_env {
    //! Thread-local environment overrides for isolated tests.

    pub use crate::env::{apply_to_command, EnvGuard};
}
pub mod wc;
#[cfg(windows)]
mod windows_owner;

pub use error::CliError;

#[cfg(unix)]
pub(crate) fn os_bytes(s: &std::ffi::OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
pub(crate) fn os_bytes(s: &std::ffi::OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}
