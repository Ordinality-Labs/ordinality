//! `pqvcs-cli-core`: lower-level engine modules for the `ord` CLI.
//!
//! Owns the repository store wrapper, working-copy scanner/checkout, colocated
//! Git bridge, key helpers, operation index, revset evaluator, hooks,
//! preferences, protected composition, and fault-injection hooks so leaf
//! edits in `pqvcs-cli/src/commands/` do not recompile the core engine.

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

pub mod bridge_context;
pub mod display;
pub mod env;
pub mod error;
pub mod executable;
pub mod git;
pub mod helpers;
pub mod hooks;
pub mod keys;
pub mod ops;
pub mod prefs;
pub mod protected_compose;
pub mod repo;
pub mod revset;
pub mod temp_name;
pub mod tree_path;
pub mod wc;
#[cfg(windows)]
mod windows_owner;

#[cfg(any(test, debug_assertions))]
pub mod test_env {
    //! Thread-local environment overrides for isolated tests.

    pub use crate::env::{apply_to_command, EnvGuard};
}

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
