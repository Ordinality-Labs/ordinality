//! Thin in-process `ord` CLI runner helpers for `pqvcs-cli` integration tests.
//!
//! Kept in `crates/pqvcs-cli/tests/integration/` rather than
//! `pqvcs-cli-test-support` so `pqvcs-cli-test-support` does not depend back on
//! `pqvcs-cli` and both crates compile in parallel.

#![allow(dead_code)]

use std::env;
use std::ffi::OsStr;
use std::path::Path;
use std::process::Output;
use std::sync::{Arc, Mutex};

pub use pqvcs_cli_test_support::git::GitProbe;
pub use pqvcs_cli_test_support::OrdHarness;
use pqvcs_keystore::{DEVICE_KEY_DIR_VAR, LEGACY_DEVICE_KEY_DIR_VAR};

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

fn run_harness_in_process_inner<I, S>(
    ord: &OrdHarness,
    cwd: &Path,
    args: I,
    extra_env: &[(&str, Option<&OsStr>)],
    stdin: Option<&[u8]>,
) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut guard = pqvcs_cli::test_env::EnvGuard::new();
    guard.remove(DEVICE_KEY_DIR_VAR);
    guard.set(LEGACY_DEVICE_KEY_DIR_VAR, ord.key_dir());
    guard.set("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir());
    guard.set("ORD_CONFIG_HOME", ord.dir().join("config-home"));
    guard.remove("ORD_AGENT_RUN");
    guard.remove("ORD_AGENT_KEY");
    for (name, value) in extra_env {
        match value {
            Some(v) => guard.set(name, v),
            None => guard.remove(name),
        }
    }
    let result = match stdin {
        Some(bytes) => pqvcs_cli::run_in_process_with_stdin(cwd, args, bytes),
        None => pqvcs_cli::run_in_process(cwd, args),
    };
    drop(guard);
    in_process_to_output(result)
}

/// Extension methods on [`OrdHarness`] for invoking the `ord` CLI in-process.
pub trait OrdHarnessInProcessExt {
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

    /// Runs `ord` in-process in the harness's working directory with isolated
    /// thread-local environment, injected in-memory standard input, and
    /// captured stdout/stderr.
    fn run_in_process_with_stdin<I, S>(&self, args: I, stdin: &[u8]) -> Output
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

    /// Runs `ord` in-process in `cwd` with the harness's isolated thread-local
    /// environment, streaming stdout and stderr into caller-supplied shared
    /// buffers so concurrent threads can observe live output.
    fn run_in_process_with_buffers<I, S>(
        &self,
        cwd: &Path,
        args: I,
        stdout_buf: Arc<Mutex<Vec<u8>>>,
        stderr_buf: Arc<Mutex<Vec<u8>>>,
    ) -> i32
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

    fn run_in_process_with_stdin<I, S>(&self, args: I, stdin: &[u8]) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        run_harness_in_process_inner(self, &self.work(), args, &[], Some(stdin))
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
        run_harness_in_process_inner(self, cwd, args, extra_env, None)
    }

    fn run_in_process_with_buffers<I, S>(
        &self,
        cwd: &Path,
        args: I,
        stdout_buf: Arc<Mutex<Vec<u8>>>,
        stderr_buf: Arc<Mutex<Vec<u8>>>,
    ) -> i32
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut guard = pqvcs_cli::test_env::EnvGuard::new();
        guard.remove(DEVICE_KEY_DIR_VAR);
        guard.set(LEGACY_DEVICE_KEY_DIR_VAR, self.key_dir());
        guard.set("PQVCS_SIGN_KEY_DIR", self.sign_key_dir());
        guard.set("ORD_CONFIG_HOME", self.dir().join("config-home"));
        guard.remove("ORD_AGENT_RUN");
        guard.remove("ORD_AGENT_KEY");
        pqvcs_cli::run_in_process_with_buffers(cwd, args, stdout_buf, stderr_buf)
    }
}

/// Runs `ord` in-process in `cwd` with per-call thread-local `EnvGuard`
/// overrides (`(key, Some(val) | None)`) and captured stdout/stderr.
///
/// Suitable for `TestDir`-based tests (such as offline `proof verify`
/// invocations) that do not require an [`OrdHarness`].
pub fn run_in_process_with_env<I, S>(
    cwd: &Path,
    args: I,
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut guard = pqvcs_cli::test_env::EnvGuard::new();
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

/// Runs `ord` in-process in `cwd` with captured stdout/stderr and no extra
/// environment overrides.
pub fn run_in_process_in<I, S>(cwd: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    run_in_process_with_env(cwd, args, &[])
}

/// Runs `ord` in-process in `cwd` with the same Git isolation environment as
/// `pqvcs_cli_test_support::git::ord_command` plus any caller-supplied overrides.
pub fn run_ord_in_process_with_env<I, S>(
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

/// Runs `ord` in-process in `cwd` with the same Git isolation environment as
/// `pqvcs_cli_test_support::git::ord_command`.
pub fn run_ord_in_process_in(ord: &OrdHarness, cwd: &Path, args: &[&str]) -> Output {
    run_ord_in_process_with_env(ord, cwd, args, &[])
}

/// Runs `ord` in-process in `cwd` with Git isolation and asserts success.
pub fn ok_ord_in_process_in(ord: &OrdHarness, cwd: &Path, args: &[&str]) -> Output {
    let out = run_ord_in_process_in(ord, cwd, args);
    assert!(out.status.success(), "ord {args:?}: {out:?}");
    out
}

/// Runs `ord` in-process in `ord.work()` with the same Git isolation
/// environment as `pqvcs_cli_test_support::git::ord_command`.
pub fn run_ord_in_process(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process_in(ord, &ord.work(), args)
}

/// Runs `ord` in-process with Git isolation and asserts success.
pub fn ok_ord_in_process(ord: &OrdHarness, args: &[&str]) -> Output {
    ok_ord_in_process_in(ord, &ord.work(), args)
}

/// Runs `ord` in-process in `ord.work()` with the same Git isolation
/// environment as `pqvcs_cli_test_support::git::ord_command` plus `extra_env`.
pub fn run_ord_with_env(
    ord: &OrdHarness,
    args: &[&str],
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output {
    run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
}

/// Like [`run_ord_with_env`], but clears `NO_COLOR` and `CLICOLOR_FORCE`
/// before applying `extra_env`.
pub fn run_ord_with_env_plain(
    ord: &OrdHarness,
    args: &[&str],
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output {
    let mut env = vec![("NO_COLOR", None), ("CLICOLOR_FORCE", None)];
    env.extend_from_slice(extra_env);
    run_ord_in_process_with_env(ord, &ord.work(), args, &env)
}

/// Extension methods on [`GitProbe`] for invoking the `ord` CLI in-process
/// through the probe's Git shim.
pub trait GitProbeInProcessExt {
    /// Runs `ord` in-process through this probe's Git shim with optional extra
    /// environment overrides.
    fn run_in_process_with_env<I, S>(
        &self,
        ord: &OrdHarness,
        cwd: &Path,
        args: I,
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>;

    /// Runs `ord` in-process in `ord.work()` through this probe's Git shim with
    /// optional extra environment overrides and asserts success.
    fn ok_in_process_with_env(
        &self,
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output;

    /// Runs `ord` in-process in `ord.work()` through this probe's Git shim and
    /// asserts success.
    fn ok_in_process(&self, ord: &OrdHarness, args: &[&str]) -> Output;
}

impl GitProbeInProcessExt for GitProbe {
    fn run_in_process_with_env<I, S>(
        &self,
        ord: &OrdHarness,
        cwd: &Path,
        args: I,
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let path = env::var_os("PATH").unwrap();
        let path = env::join_paths(
            [self.exe.parent().unwrap().to_path_buf()]
                .into_iter()
                .chain(env::split_paths(&path)),
        )
        .unwrap();
        let mut env_entries: Vec<(&str, Option<&OsStr>)> = vec![
            ("PATH", Some(path.as_os_str())),
            ("ORD_GIT", Some(self.exe.as_os_str())),
            ("TEST_REAL_GIT", Some(self.real_git().as_os_str())),
            ("TEST_GIT_STARTS", Some(self.trace().as_os_str())),
            ("TEST_GIT_MODE", None),
            ("TEST_GIT_READY", None),
            ("TEST_GIT_RELEASE", None),
        ];
        env_entries.extend_from_slice(extra_env);
        run_ord_in_process_with_env(ord, cwd, args, &env_entries)
    }

    fn ok_in_process_with_env(
        &self,
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output {
        let out = self.run_in_process_with_env(ord, &ord.work(), args, extra_env);
        assert!(out.status.success(), "probed ord {args:?}: {out:?}");
        out
    }

    fn ok_in_process(&self, ord: &OrdHarness, args: &[&str]) -> Output {
        self.ok_in_process_with_env(ord, args, &[])
    }
}
