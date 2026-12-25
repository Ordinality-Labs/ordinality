//! Thin in-process `ord` command adapters for `pqvcs-cli` integration tests.
//!
//! Kept in `pqvcs-cli` rather than `pqvcs-cli-test-support` to avoid a
//! dependency cycle with `pqvcs_cli::commands`.

#![allow(dead_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Output;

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
            patch: false,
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

/// Extension trait adding in-process `ord` CLI dispatch methods to [`OrdHarness`].
pub(crate) trait OrdHarnessInProcessExt {
    /// Runs `ord` in-process in `cwd` with the harness's isolated thread-local
    /// environment (`PQVCS_KEY_DIR`, `PQVCS_SIGN_KEY_DIR`, `ORD_CONFIG_HOME`,
    /// removing `ORD_AGENT_RUN` and `ORD_AGENT_KEY`), without mutating the
    /// process working directory or process-wide environment.
    fn run_in_process_in<I, S>(&self, cwd: &Path, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>;

    /// Runs `ord` in-process in the harness's working directory with isolated
    /// thread-local environment and captured stdout/stderr.
    fn run_in_process<I, S>(&self, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>;

    /// Runs `ord` in-process in `cwd` with the harness's isolated thread-local
    /// environment plus per-call `(key, Some(val) | None)` overrides.
    fn run_in_process_with_env<I, S>(
        &self,
        cwd: &Path,
        args: I,
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>;
}

impl OrdHarnessInProcessExt for OrdHarness {
    fn run_in_process_in<I, S>(&self, cwd: &Path, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_in_process_with_env(cwd, args, &[])
    }

    fn run_in_process<I, S>(&self, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_in_process_in(&self.work(), args)
    }

    fn run_in_process_with_env<I, S>(
        &self,
        cwd: &Path,
        args: I,
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut guard = EnvGuard::new();
        guard.remove("ORD_KEY_DIR");
        guard.set("PQVCS_KEY_DIR", self.key_dir());
        guard.set("PQVCS_SIGN_KEY_DIR", self.sign_key_dir());
        guard.set("ORD_CONFIG_HOME", self.dir().join("config-home"));
        guard.remove("ORD_AGENT_RUN");
        guard.remove("ORD_AGENT_KEY");
        for (name, value) in extra_env {
            match value {
                Some(v) => guard.set(name, v),
                None => guard.remove(name),
            }
        }
        let result = pqvcs_cli::run_in_process(cwd, args);
        drop(guard);
        in_process_to_output(result)
    }
}

fn in_process_to_output(result: pqvcs_cli::InProcessOutput) -> Output {
    #[cfg(unix)]
    let status = {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw((result.exit_code & 0xff) << 8)
    };
    #[cfg(windows)]
    let status = {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(result.exit_code as u32)
    };
    Output {
        status,
        stdout: result.stdout,
        stderr: result.stderr,
    }
}

/// Runs `ord` in-process in `cwd` with the same Git isolation environment as
/// `ord_command` plus any caller-supplied overrides.
pub(crate) fn run_ord_in_process_with_env<I, S>(
    ord: &OrdHarness,
    cwd: &Path,
    args: I,
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let xdg_config = ord.dir().join(".config");
    let mut env_entries: Vec<(&str, Option<&OsStr>)> = vec![
        ("HOME", Some(ord.dir().as_os_str())),
        ("USERPROFILE", Some(ord.dir().as_os_str())),
        ("XDG_CONFIG_HOME", Some(xdg_config.as_os_str())),
        ("GIT_CONFIG_NOSYSTEM", Some(OsStr::new("1"))),
        ("GIT_ATTR_NOSYSTEM", Some(OsStr::new("1"))),
        ("LC_ALL", Some(OsStr::new("C"))),
        ("GIT_AUTHOR_NAME", Some(OsStr::new("Ord Test Author"))),
        ("GIT_AUTHOR_EMAIL", Some(OsStr::new("author@ord.invalid"))),
        ("GIT_COMMITTER_NAME", Some(OsStr::new("Ord Test Committer"))),
        (
            "GIT_COMMITTER_EMAIL",
            Some(OsStr::new("committer@ord.invalid")),
        ),
        ("GIT_DIR", None),
        ("GIT_WORK_TREE", None),
        ("GIT_COMMON_DIR", None),
        ("GIT_INDEX_FILE", None),
        ("GIT_OBJECT_DIRECTORY", None),
        ("GIT_ALTERNATE_OBJECT_DIRECTORIES", None),
        ("GIT_NAMESPACE", None),
        ("GIT_CEILING_DIRECTORIES", None),
        ("GIT_DISCOVERY_ACROSS_FILESYSTEM", None),
        ("GIT_REPLACE_REF_BASE", None),
        ("GIT_NO_REPLACE_OBJECTS", None),
        ("GIT_CONFIG", None),
        ("GIT_CONFIG_COUNT", None),
        ("GIT_CONFIG_PARAMETERS", None),
        ("GIT_CONFIG_GLOBAL", None),
        ("GIT_CONFIG_SYSTEM", None),
        ("GIT_DEFAULT_HASH", None),
        ("GIT_DEFAULT_REF_FORMAT", None),
        ("GIT_TEMPLATE_DIR", None),
        ("ORD_AGENT_KEY", None),
        ("ORD_AGENT_RUN", None),
        ("ORD_TEST_INDEX_RETRY_MS", None),
        ("ORD_GIT", None),
    ];
    env_entries.extend_from_slice(extra_env);
    ord.run_in_process_with_env(cwd, args, &env_entries)
}

/// Runs `ord` in-process in `ord.work()` with the same Git isolation
/// environment as `ord_command`.
pub(crate) fn run_ord_in_process(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process_with_env(ord, &ord.work(), args, &[])
}

/// Runs `ord` in-process with Git isolation and asserts success.
pub(crate) fn ok_ord_in_process(ord: &OrdHarness, args: &[&str]) -> Output {
    let out = run_ord_in_process(ord, args);
    assert!(out.status.success(), "ord {args:?}: {out:?}");
    out
}
