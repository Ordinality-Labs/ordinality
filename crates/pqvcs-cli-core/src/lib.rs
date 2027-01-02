//! `pqvcs-cli-core`: shared foundation types, repository access, keys,
//! operation log, preferences, revset, protected composition, and core
//! working-copy data structures for the `ord` CLI.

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

pub mod agent_policy;
pub mod codeowners;
#[cfg(test)]
mod codeowners_tests;
pub mod command_tokens;
pub mod commit_graph;
pub mod diag;
pub(crate) mod diagnostic;
pub mod display;
#[cfg(test)]
mod display_tests;
pub mod env;
pub mod error;
pub mod executable;
pub(crate) mod git_config_parse;
pub mod git_dirs;
pub mod head;
pub mod helpers;
pub mod hosted_state;
#[cfg(test)]
mod hosted_state_tests;
pub mod keys;
pub mod ops;
mod ops_checkpoint;
mod ops_checkpoint_codec;
mod ops_checkpoint_guard;
mod ops_checkpoint_tail;
#[cfg(test)]
mod ops_checkpoint_tests;
#[cfg(test)]
mod ops_git_sync_tests;
mod ops_lazy;
mod ops_rebase;
mod ops_recovery;
pub mod prefs;
pub mod private_fs;
pub mod protected_compose;
pub mod repo;
mod repo_workspace;
pub mod stderr;
pub mod temp_name;
pub mod trailers;
#[cfg(test)]
mod trailers_tests;
pub mod tree_path;
pub mod wc;
#[cfg(windows)]
pub mod windows_file_info;
#[cfg(windows)]
pub mod windows_find_entry;
#[cfg(windows)]
mod windows_owner;
pub mod workspace_registry;

#[cfg(any(test, debug_assertions))]
pub mod test_env {
    //! Thread-local environment overrides for isolated tests.

    pub use crate::env::{apply_to_command, var, var_os, EnvGuard};
}
#[cfg(any(test, debug_assertions))]
pub mod test_tmp;
#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub use ops_rebase::syncfs_hook as oplog_syncfs_hook;

pub use error::{CliDiagnostic, CliError, EntityKind};

/// Creates a Unix FIFO at `path` with the given `mkfifo -m` mode for test
/// fixtures.
#[cfg(all(unix, any(test, debug_assertions)))]
#[doc(hidden)]
#[allow(clippy::expect_used, clippy::panic)]
pub fn mkfifo_for_test(path: &std::path::Path, mode: &str) {
    let status = std::process::Command::new("mkfifo")
        .args(["-m", mode])
        .arg(path)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}
