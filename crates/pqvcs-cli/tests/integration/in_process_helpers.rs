//! Thin in-process `ord` command adapters for `pqvcs-cli` integration tests.
//!
//! Kept in `pqvcs-cli` rather than `pqvcs-cli-test-support` to avoid a
//! dependency cycle with `pqvcs_cli::commands`.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use pqvcs_cli::commands::agent::AgentArgs;
use pqvcs_cli::commands::git::{git, GitCommand, SyncArgs};
use pqvcs_cli::commands::init::InitArgs;
use pqvcs_cli::commands::save::SaveArgs;
use pqvcs_cli::commands::status::StatusArgs;
use pqvcs_cli::commands::undo::UndoArgs;
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::keys::AgentCredentials;
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli::CliError;
use pqvcs_cli_test_support::common::git::{isolate_git_env, GitProbe};
use pqvcs_cli_test_support::common::OrdHarness;

/// Builds an in-process [`RunContext`] for `ord` pointing at `ord.work()` and
/// `ord.key_dir()` with device-only signing.
pub(crate) fn run_context(ord: &OrdHarness) -> RunContext {
    RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
        .without_agent_credentials()
}

/// Builds an in-process [`RunContext`] for `ord` whose `child_dir()` is
/// `Some(ord.work())`, matching `ord -C <work>` for `ord agent`.
pub(crate) fn run_context_with_child_dir(ord: &OrdHarness) -> RunContext {
    RunContext::resolve_from(&ord.work(), &[PathBuf::from(".")], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
        .without_agent_credentials()
}

/// Builds an in-process [`RunContext`] for `ord` with explicit agent
/// credentials (`run` hex and `Secret_Key_Text`).
pub(crate) fn run_context_with_agent(ord: &OrdHarness, run: &str, key: &str) -> RunContext {
    RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
        .with_agent_credentials(AgentCredentials::from_str_pair(run, key))
}

/// Runs `ord init` in-process with isolated Git environment overrides.
pub(crate) fn init_in_process(ord: &OrdHarness, args: &InitArgs) {
    let _env = isolate_git_env(ord);
    let ctx = run_context(ord);
    pqvcs_cli::commands::init::init(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord init failed: {error}"));
}

/// Runs default `ord init` (colocated Git enabled) in-process.
pub(crate) fn init_default_in_process(ord: &OrdHarness) {
    init_in_process(
        ord,
        &InitArgs {
            git: false,
            no_git: false,
            strict: false,
            sha512: false,
            json: false,
            directory: None,
        },
    );
}

/// Runs `ord save` in-process with isolated Git environment overrides.
pub(crate) fn save_in_process(ord: &OrdHarness, args: &SaveArgs) {
    let _env = isolate_git_env(ord);
    let ctx = run_context(ord);
    pqvcs_cli::commands::save::save(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord save failed: {error}"));
}

/// Runs `ord save -m <message>` in-process with isolated Git environment overrides.
pub(crate) fn save_message_in_process(ord: &OrdHarness, message: &str, allow_empty: bool) {
    save_in_process(
        ord,
        &SaveArgs {
            message: Some(message.to_owned()),
            include: Vec::new(),
            allow_empty,
            amend: false,
            no_verify: false,
            verbose: false,
            json: false,
            paths: Vec::new(),
        },
    );
}

/// Runs `ord save` in-process with an explicit Git shim executable and
/// thread-local environment overrides, returning the command result.
pub(crate) fn try_save_with_git_shim_in_process(
    ord: &OrdHarness,
    args: &SaveArgs,
    git_exe: &Path,
    configure_env: impl FnOnce(&mut EnvGuard),
) -> Result<(), CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = run_context(ord).with_git_executable(git_exe);
    pqvcs_cli::commands::save::save(args, &ctx)
}

/// Runs `ord undo` in-process with isolated Git environment overrides.
pub(crate) fn undo_in_process(ord: &OrdHarness, args: &UndoArgs) {
    let _env = isolate_git_env(ord);
    let ctx = run_context(ord);
    pqvcs_cli::commands::undo::undo(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord undo failed: {error}"));
}

/// Runs `ord undo --run` in-process with isolated Git environment overrides.
pub(crate) fn undo_run_in_process(ord: &OrdHarness, args: &UndoArgs) {
    let _env = isolate_git_env(ord);
    let ctx = run_context(ord);
    pqvcs_cli::commands::undo_run::undo_run(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord undo --run failed: {error}"));
}

/// Runs `ord status` in-process, discarding rendered output to avoid flooding
/// parallel property test stdout.
pub(crate) fn status_in_process(ord: &OrdHarness, args: &StatusArgs) {
    let _env = isolate_git_env(ord);
    let ctx = run_context(ord);
    let mut sink = std::io::sink();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut sink)
        .unwrap_or_else(|error| panic!("in-process ord status failed: {error}"));
}

/// Runs `ord status` in-process and returns its rendered output without
/// touching global standard output.
pub(crate) fn status_output_in_process(ord: &OrdHarness, args: &StatusArgs) -> String {
    let _env = isolate_git_env(ord);
    let ctx = run_context(ord);
    let mut out = Vec::new();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut out)
        .unwrap_or_else(|error| panic!("in-process ord status failed: {error}"));
    String::from_utf8(out).expect("ord status output is valid UTF-8")
}

/// Runs `ord status` in-process with an optional explicit Git shim executable
/// and custom thread-local environment overrides, discarding rendered output.
pub(crate) fn try_status_with_git_shim_in_process(
    ord: &OrdHarness,
    args: &StatusArgs,
    git_exe: Option<&Path>,
    configure_env: impl FnOnce(&mut EnvGuard),
) -> Result<(), CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let mut ctx = run_context(ord);
    if let Some(exe) = git_exe {
        ctx = ctx.with_git_executable(exe);
    }
    let mut sink = std::io::sink();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut sink)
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

/// Runs `ord agent` in-process while spawning the real target child process.
pub(crate) fn run_agent_in_process(
    ord: &OrdHarness,
    args: &AgentArgs,
    configure_env: impl FnOnce(&mut EnvGuard),
) -> Result<i32, CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = run_context_with_child_dir(ord);
    pqvcs_cli::commands::agent::run_agent_in_process(args, &ctx)
}

/// Extension trait adding in-process `ord status` and `ord save` helpers to [`GitProbe`].
pub(crate) trait GitProbeInProcessExt {
    /// Runs `ord status` in-process through this probe's Git shim.
    fn status_in_process(&self, ord: &OrdHarness);

    /// Runs `ord save` in-process through this probe's Git shim.
    fn save_in_process(&self, ord: &OrdHarness, args: &SaveArgs);
}

impl GitProbeInProcessExt for GitProbe {
    fn status_in_process(&self, ord: &OrdHarness) {
        try_status_with_git_shim_in_process(ord, &StatusArgs::default(), Some(&self.exe), |env| {
            self.configure_env(env)
        })
        .unwrap_or_else(|error| panic!("in-process probed ord status failed: {error}"));
    }

    fn save_in_process(&self, ord: &OrdHarness, args: &SaveArgs) {
        try_save_with_git_shim_in_process(ord, args, &self.exe, |env| self.configure_env(env))
            .unwrap_or_else(|error| panic!("in-process probed ord save failed: {error}"));
    }
}
