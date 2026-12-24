//! Thin in-process `ord` command adapters for `pqvcs-cli` integration tests.
//!
//! Kept in `pqvcs-cli` rather than `pqvcs-cli-test-support` to avoid a
//! dependency cycle with `pqvcs_cli::commands`.

use pqvcs_cli::commands::git::{git, GitCommand, SyncArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::CliError;
use pqvcs_cli_test_support::common::git::isolate_git_env;
use pqvcs_cli_test_support::common::OrdHarness;

/// Builds a [`RunContext`] targeting `ord.work()` with `ord`'s isolated device
/// key store.
pub(crate) fn run_context(ord: &OrdHarness) -> RunContext {
    RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
}

/// Runs `ord git sync` in-process with isolated Git environment overrides,
/// returning any [`CliError`] to the caller.
pub(crate) fn try_git_sync_in_process(ord: &OrdHarness) -> Result<(), CliError> {
    let _env = isolate_git_env(ord);
    let ctx = run_context(ord);
    git(&GitCommand::Sync(SyncArgs::default()), &ctx)
}

/// Runs `ord git sync` in-process with isolated Git environment overrides and
/// panics on failure.
pub(crate) fn git_sync_in_process(ord: &OrdHarness) {
    try_git_sync_in_process(ord)
        .unwrap_or_else(|error| panic!("in-process ord git sync failed: {error}"));
}
