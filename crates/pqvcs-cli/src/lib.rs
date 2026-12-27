//! `pqvcs-cli`: the `ord` command, M2's local daily driver.
//!
//! Thin dispatch and `pub use` facade over the parallel CLI domain crates:
//! `pqvcs-cli-runtime`, `pqvcs-cli-hosted`, `pqvcs-cli-engine`,
//! `pqvcs-cli-proof`, `pqvcs-cli-rehearse`, `pqvcs-cli-agent`,
//! `pqvcs-cli-inspect`, and `pqvcs-cli-mutate`.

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

#[allow(missing_docs)]
mod cli;
pub mod commands;

pub use pqvcs_cli_core::diag;
pub use pqvcs_cli_core::display;
pub use pqvcs_cli_core::error;
pub use pqvcs_cli_core::head;
pub use pqvcs_cli_core::keys;
pub use pqvcs_cli_core::ops;
pub use pqvcs_cli_core::prefs;
pub use pqvcs_cli_core::repo;
#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_core::test_env;
#[cfg(any(test, debug_assertions))]
pub use pqvcs_cli_core::test_tmp;
pub use pqvcs_cli_core::{CliDiagnostic, CliError};

pub use pqvcs_cli_git::git;
pub use pqvcs_cli_git::BridgeContextGitExt;

pub use pqvcs_cli_runtime::json;
pub use pqvcs_cli_runtime::term;
pub use pqvcs_cli_runtime::trust;

pub use pqvcs_cli_engine::revset;
pub use pqvcs_cli_engine::wc;
pub use pqvcs_cli_proof::proof;

pub use cli::{run_binary, run_in_process, InProcessOutput};

/// Internal test hooks exposed only in debug/test builds for relocated unit
/// tests under `tests/integration/`. Compiled out completely in release builds.
#[doc(hidden)]
#[cfg(any(test, debug_assertions))]
pub mod test_hooks {
    pub use crate::cli::alias::{expand_cli_aliases_from, scan_leading_for_alias};
    pub use crate::cli::color::apply_clap_color;
    pub use crate::cli::complete::{
        complete_branches_in_dir, complete_config_keys, complete_revisions_in_dir,
        complete_tags_in_dir, complete_workspaces_in_dir,
    };
    pub use crate::cli::dispatch::{
        build_scoped_command, build_shallow_top_level_command, build_version_command,
        is_top_level_help_request, is_version_request, parse_cli_from, scan_stage_one,
        targets_proof_verify, HelpLevel, NestedChild, TopCommand,
    };
    pub use crate::cli::fast_path::{match_fast_path, FastPath, FastPathCommand};
    pub use crate::cli::help::{
        cached_categorized_help_sections, help_topic_text, match_top_level_help_kind,
        resolve_top_level_help, TopLevelHelpKind, TopLevelHelpStream, COMMAND_CATEGORIES,
        CORE_COMMANDS, TOP_LEVEL_LONG_HELP_ANSI, TOP_LEVEL_LONG_HELP_PLAIN,
        TOP_LEVEL_SHORT_HELP_ANSI, TOP_LEVEL_SHORT_HELP_PLAIN,
    };
    pub use crate::cli::{build_cli_command, parse_lock_timeout, run_with_sinks, Cli};

    use crate::commands::BridgeContext;
    use crate::error::CliError;
    use crate::keys::{KeyStoreProvider, SignerProvider};
    use crate::ops::OpIndex;
    use crate::repo::Repo;
    use crate::wc::scan::SnapshotReport;

    /// Pre-command preparation for `ord status` (test hook).
    pub fn prepare_for_status(
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &(impl SignerProvider + ?Sized),
        key_store: &(impl KeyStoreProvider + ?Sized),
    ) -> Result<(SnapshotReport, BridgeContext), CliError> {
        crate::commands::prepare_for_status(repo, idx, signer, key_store)
    }
}

/// Registers the `pqvcs-cli-git` bridge provider and the `pqvcs-cli-agent`
/// dead-run cleanup callback.
#[doc(hidden)]
pub fn register_runtime_hooks() {
    pqvcs_cli_git::register_bridge_provider();
    pqvcs_cli_engine::commands::register_dead_run_closer(
        pqvcs_cli_agent::commands::close_dead_runs_hook,
    );
}

pub(crate) fn ensure_dead_run_closer_registered() {
    register_runtime_hooks();
}
