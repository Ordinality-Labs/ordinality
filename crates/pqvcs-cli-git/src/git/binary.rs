//! Git executable discovery and plumbing commands.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use pqvcs_cli_core::CliError;

/// The oldest Git version the bridge supports.
const MINIMUM_VERSION: (u32, u32, u32) = (2, 34, 0);
/// Git's error output is capped before it is stored in [`CliError::Git`].
const STDERR_LIMIT: usize = 4096;
/// Git resolves hooks below the configured path; the null device is not a directory.
#[cfg(not(windows))]
const HOOKS_OVERRIDE: &str = "core.hooksPath=/dev/null";
#[cfg(windows)]
const HOOKS_OVERRIDE: &str = r"core.hooksPath=\\.\NUL";

/// Variables that can redirect Git's repository, object or configuration
/// lookup, plus the agent secret that no Git child needs.
pub(crate) const REMOVED_ENVIRONMENT: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_COMMON_DIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "ORD_AGENT_KEY",
];

/// Effective `core.hooksPath` setting read from Git configuration without
/// applying [`HOOKS_OVERRIDE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GitHooksPath {
    /// `core.hooksPath` is not configured; Git uses `.git/hooks`.
    Unset,
    /// `core.hooksPath` is explicitly set to an empty value.
    Disabled,
    /// `core.hooksPath` resolved to a concrete directory path.
    Custom(PathBuf),
}

/// The Git binary and the repository it is configured to work on.
#[derive(Debug)]
pub struct Git {
    exe: PathBuf,
    version: (u32, u32, u32),
    git_dir: PathBuf,
    work_tree: PathBuf,
}

/// Why a usable Git binary could not be selected for this command.
#[derive(Debug)]
pub struct Unavailable(
    /// The reason Git is unavailable.
    pub &'static str,
);

/// A long-running Git child with piped input and output.
///
/// The child implements [`Read`], [`BufRead`], and [`Write`]. Its standard
/// error is null: batch protocols report protocol errors on standard output,
/// and an unpiped error stream cannot deadlock the child while the Bridge is
/// waiting for an answer. Dropping the child closes its input and terminates
/// it if it does not exit by itself.
#[derive(Debug)]
pub struct Batch {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: BufReader<ChildStdout>,
}

impl Read for Batch {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl BufRead for Batch {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.stdout.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.stdout.consume(amt);
    }
}

impl Write for Batch {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.stdin {
            Some(stdin) => stdin.write(buf),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "batch stdin is closed",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.stdin {
            Some(stdin) => stdin.flush(),
            None => Ok(()),
        }
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.flush();
            drop(stdin);
        }
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        for delay_ms in [0u64, 1, 2, 5, 10, 20, 50] {
            if delay_ms == 0 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type GitVersion = (u32, u32, u32);
type VersionCache = BTreeMap<PathBuf, GitVersion>;

/// Environment variables that determine which Git executable is selected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ExecutableEnvKey {
    ord_git: Option<OsString>,
    path: Option<OsString>,
    pathext: Option<OsString>,
    msystem: Option<OsString>,
}

impl ExecutableEnvKey {
    fn current() -> Self {
        Self {
            ord_git: pqvcs_cli_core::env::var_os("ORD_GIT"),
            path: pqvcs_cli_core::env::var_os("PATH"),
            pathext: pqvcs_cli_core::env::var_os("PATHEXT"),
            msystem: pqvcs_cli_core::env::var_os("MSYSTEM"),
        }
    }
}

type ExecutableCache = BTreeMap<ExecutableEnvKey, PathBuf>;

/// Verified Git versions cached per resolved executable path for this process.
static VERIFIED_VERSIONS: Mutex<VersionCache> = Mutex::new(BTreeMap::new());
/// Resolved Git executable paths cached per environment key for this process.
static SELECTED_EXECUTABLES: Mutex<ExecutableCache> = Mutex::new(BTreeMap::new());

fn cached_process_version(exe: &Path) -> Option<GitVersion> {
    VERIFIED_VERSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(exe)
        .copied()
}

fn cache_process_version(exe: PathBuf, version: GitVersion) {
    VERIFIED_VERSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(exe, version);
}

impl Git {
    /// Finds a supported Git binary for the repository at `root`.
    pub fn find(root: &Path) -> Result<Git, Unavailable> {
        let root =
            std::path::absolute(root).map_err(|_| Unavailable("repository root unavailable"))?;
        let exe = selected_executable().ok_or(Unavailable("git not found"))?;
        let cached_version = cached_process_version(&exe)
            .or_else(|| crate::git::config::cached_version(&root, &exe));
        if let Some(version) = cached_version {
            if let Some(git) = Self::from_cached_version(root.clone(), exe.clone(), version) {
                return Ok(git);
            }
        }
        Self::find_without_config_cache(root, exe)
    }

    /// Constructs a [`Git`] handle from a version validated by a caller's
    /// `config-cache` check, without re-reading `config-cache` or invoking Git.
    pub(crate) fn from_cached_version(
        root: PathBuf,
        exe: PathBuf,
        version: GitVersion,
    ) -> Option<Git> {
        if version < MINIMUM_VERSION {
            return None;
        }
        if cached_process_version(&exe).is_some_and(|cached| cached != version) {
            return None;
        }
        cache_process_version(exe.clone(), version);
        Some(Git {
            exe,
            version,
            git_dir: root.join(".git"),
            work_tree: root,
        })
    }

    /// Resolves and verifies a [`Git`] handle for `root` and `exe` using the
    /// in-process version cache or `git version`, without reading `config-cache`.
    pub(crate) fn find_without_config_cache(
        root: PathBuf,
        exe: PathBuf,
    ) -> Result<Git, Unavailable> {
        if let Some(version) = cached_process_version(&exe) {
            if version >= MINIMUM_VERSION {
                return Ok(Git {
                    exe,
                    version,
                    git_dir: root.join(".git"),
                    work_tree: root,
                });
            }
        }
        let git = Git {
            exe,
            version: (0, 0, 0),
            git_dir: root.join(".git"),
            work_tree: root,
        };
        let output = git
            .run(&[OsStr::new("version")], b"")
            .map_err(|_| Unavailable("git version failed"))?;
        let version = parse_version(&output).ok_or(Unavailable("unrecognized git version"))?;
        if version < MINIMUM_VERSION {
            return Err(Unavailable("git older than 2.34"));
        }
        cache_process_version(git.exe.clone(), version);
        Ok(Git { version, ..git })
    }

    /// The repository's Git directory.
    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// The repository's working tree directory.
    pub fn work_tree(&self) -> &Path {
        &self.work_tree
    }

    /// Runs one remote Git transport command (`fetch`, `push`, `lfs`, or
    /// `submodule`) with inherited stdio so progress, remote hooks, pull
    /// request links, and interactive authentication prompts reach the user.
    ///
    /// Keeps [`REMOVED_ENVIRONMENT`] scrubbing and [`HOOKS_OVERRIDE`] active,
    /// and only disables `GIT_TERMINAL_PROMPT` when standard input is not a
    /// terminal.
    pub fn run_interactive(&self, args: &[&OsStr]) -> Result<(), CliError> {
        self.run_interactive_inner(args, io::stdin().is_terminal(), false)
    }

    /// Runs one interactive Git command (specifically `ord git push` when push
    /// hooks are enabled) with inherited stdio and [`REMOVED_ENVIRONMENT`]
    /// scrubbing, omitting [`HOOKS_OVERRIDE`] so repository hooks such as
    /// `pre-push` and `git-lfs pre-push` execute normally.
    pub fn run_interactive_with_hooks(&self, args: &[&OsStr]) -> Result<(), CliError> {
        self.run_interactive_inner(args, io::stdin().is_terminal(), true)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn run_interactive_with_tty(
        &self,
        args: &[&OsStr],
        stdin_is_tty: bool,
    ) -> Result<(), CliError> {
        self.run_interactive_inner(args, stdin_is_tty, false)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn run_interactive_with_hooks_and_tty(
        &self,
        args: &[&OsStr],
        stdin_is_tty: bool,
    ) -> Result<(), CliError> {
        self.run_interactive_inner(args, stdin_is_tty, true)
    }

    fn run_interactive_inner(
        &self,
        args: &[&OsStr],
        stdin_is_tty: bool,
        allow_hooks: bool,
    ) -> Result<(), CliError> {
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", &self.work_tree));
        if !allow_hooks {
            command.args(["-c", HOOKS_OVERRIDE]);
        }
        command
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment_interactive(&mut command, stdin_is_tty);
        let name = command_name(args);
        let mut child =
            spawn_command(&mut command).map_err(|e| git_error(&name, None, e.to_string()))?;
        let status = child
            .wait()
            .map_err(|e| git_error(&name, None, e.to_string()))?;
        if !status.success() {
            return Err(git_error(&name, status.code(), "see Git output above"));
        }
        Ok(())
    }

    /// Runs one Git command, writing `stdin` and returning its standard output.
    pub fn run(&self, args: &[&OsStr], stdin: &[u8]) -> Result<Vec<u8>, CliError> {
        let mut command = self.command(args);
        command
            .stdin(if stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let name = command_name(args);
        execute(command, &name, stdin)
    }

    /// Runs one Git command without inheriting stdio, keeping repository hooks
    /// enabled (unlike [`Git::run`], which passes `core.hooksPath=/dev/null`).
    /// Used by `ord git push --json` when opt-in `pre-push` hooks are active so
    /// Git output cannot pollute stdout.
    pub fn run_with_hooks(&self, args: &[&OsStr], stdin: &[u8]) -> Result<Vec<u8>, CliError> {
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", &self.work_tree))
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(if stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        let name = command_name(args);
        execute(command, &name, stdin)
    }

    /// Runs one Git command on the same repository, with `work_tree` as the
    /// work tree and current directory and `index` as the index file. The
    /// real work tree is in [`WORK_TREE_ENV`].
    pub fn run_in(
        &self,
        work_tree: &Path,
        index: &Path,
        args: &[&OsStr],
        stdin: &[u8],
    ) -> Result<Vec<u8>, CliError> {
        let mut command = self.command_in(work_tree, args);
        command
            .env("GIT_INDEX_FILE", index)
            .env(WORK_TREE_ENV, &self.work_tree)
            .stdin(if stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let name = command_name(args);
        execute(command, &name, stdin)
    }

    /// Starts a Git child for batch requests.
    pub fn batch(&self, args: &[&OsStr]) -> Result<Batch, CliError> {
        let name = command_name(args);
        let command = self.command(args);
        spawn_batch(command, &name)
    }

    /// Starts a Git child for batch requests on the same repository, with
    /// `work_tree` as the work tree and current directory and `index` as the
    /// index file. The real work tree is in [`WORK_TREE_ENV`].
    pub fn batch_in(
        &self,
        work_tree: &Path,
        index: &Path,
        args: &[&OsStr],
    ) -> Result<Batch, CliError> {
        let name = command_name(args);
        let mut command = self.command_in(work_tree, args);
        command
            .env("GIT_INDEX_FILE", index)
            .env(WORK_TREE_ENV, &self.work_tree);
        spawn_batch(command, &name)
    }

    /// The resolved Git executable path.
    pub(crate) fn exe(&self) -> &Path {
        &self.exe
    }

    /// The version read from this Git executable.
    pub(crate) fn version(&self) -> (u32, u32, u32) {
        self.version
    }

    /// Runs Git's repository discovery in the work tree, without naming the
    /// repository, so Git applies its `safe.directory` ownership check and
    /// confirms discovery resolves to the expected local `.git` directory.
    pub(crate) fn check_discovery(&self) -> Result<(), CliError> {
        let args = [OsStr::new("rev-parse"), OsStr::new("--absolute-git-dir")];
        let mut command = Command::new(&self.exe);
        command
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        let stdout = match execute(command, "rev-parse", b"") {
            Ok(stdout) => stdout,
            Err(CliError::Git { stderr, .. })
                if stderr.to_ascii_lowercase().contains("dubious ownership") =>
            {
                return Err(CliError::GitOwnershipRefused(stderr));
            }
            Err(error) => return Err(error),
        };
        let trimmed = stdout.strip_suffix(b"\n").unwrap_or(&stdout);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if trimmed.is_empty() || trimmed.contains(&b'\n') || trimmed.contains(&0) {
            return Err(CliError::GitData(
                "git rev-parse --absolute-git-dir returned an invalid path",
            ));
        }
        let discovered = discovery_path_from_bytes(trimmed)?;
        let expected = fs::canonicalize(&self.git_dir).map_err(|_| {
            CliError::NotColocatable("expected local .git directory could not be resolved")
        })?;
        let actual = fs::canonicalize(&discovered)
            .map_err(|_| CliError::GitData("discovered Git directory could not be resolved"))?;
        if actual != expected {
            return Err(CliError::NotColocatable(
                "Git discovered a repository outside the local .git directory",
            ));
        }
        Ok(())
    }

    /// Reads effective `core.hooksPath` for this repository without applying
    /// [`HOOKS_OVERRIDE`], so opt-in `pre-commit` hook bridging honors the
    /// user's and repository's configured hooks directory while internal Git
    /// plumbing keeps hooks disabled.
    pub(crate) fn read_hooks_path(&self) -> Result<GitHooksPath, CliError> {
        crate::git::config::check_repo_config_regular(
            &self.git_dir,
            crate::git::colocate::is_colocated_at(&self.work_tree),
        )?;
        self.check_discovery()?;
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", &self.work_tree))
            .args(["config", "--path", "-z", "--get", "core.hooksPath"])
            .current_dir(&self.work_tree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        let child =
            spawn_command(&mut command).map_err(|e| git_error("config", None, e.to_string()))?;
        let output = child
            .wait_with_output()
            .map_err(|e| git_error("config", None, e.to_string()))?;
        if output.status.code() == Some(1) && output.stderr.is_empty() {
            return Ok(GitHooksPath::Unset);
        }
        if !output.status.success() {
            return Err(git_error(
                "config",
                output.status.code(),
                String::from_utf8_lossy(cut_stderr(&output.stderr)).into_owned(),
            ));
        }
        let raw = output
            .stdout
            .strip_suffix(&[0])
            .unwrap_or(output.stdout.as_slice());
        if raw.is_empty() {
            return Ok(GitHooksPath::Disabled);
        }
        let path = hooks_path_from_bytes(raw)?;
        let resolved = if path.is_absolute() {
            path
        } else {
            self.work_tree.join(path)
        };
        Ok(GitHooksPath::Custom(resolved))
    }

    /// Runs `git init -q <args> <dir>` with the hook override. Unlike
    /// [`Git::run`], it names no repository, because `init` creates `dir`.
    pub(crate) fn init(&self, args: &[&OsStr], dir: &Path) -> Result<(), CliError> {
        let mut command = Command::new(&self.exe);
        command
            .args(["-c", HOOKS_OVERRIDE])
            .args(["init", "-q"])
            .args(args)
            .arg(dir)
            .current_dir(&self.work_tree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        execute(command, "init", b"").map(|_| ())
    }

    /// Builds a command with the repository boundary and hook override before
    /// every plumbing command.
    fn command(&self, args: &[&OsStr]) -> Command {
        self.command_in(&self.work_tree, args)
    }

    fn command_in(&self, work_tree: &Path, args: &[&OsStr]) -> Command {
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", work_tree))
            .args(["-c", HOOKS_OVERRIDE])
            .args(args)
            .current_dir(work_tree);
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        command
    }
}

/// Seeds the in-process selected-executable cache for the current environment
/// selection key when warm `config-cache` validation confirms `exe`.
pub(crate) fn cache_selected_executable(exe: PathBuf) {
    let key = ExecutableEnvKey::current();
    SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, exe);
}

/// The Git executable the next lookup would use, resolved like [`Git::find`]
/// resolves it, without starting the executable. Positive results are cached
/// per environment selection key for this process.
pub fn selected_executable() -> Option<PathBuf> {
    let key = ExecutableEnvKey::current();
    if let Some(cached) = SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return Some(cached);
    }
    let resolved = select_executable().map(|path| resolved_path(&path))?;
    SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, resolved.clone());
    Some(resolved)
}

/// Parses the first three dot-separated numbers after `git version `.
pub(crate) fn parse_version(output: &[u8]) -> Option<(u32, u32, u32)> {
    let text = std::str::from_utf8(output).ok()?.trim();
    let rest = text.strip_prefix("git version ")?;
    let mut parts = rest.split('.');
    let major = digits_only(parts.next()?)?;
    let minor = digits_only(parts.next()?)?;
    let patch = digits_prefix(parts.next()?)?;
    Some((major, minor, patch))
}

/// Spawns `command`, retrying `ETXTBSY` briefly during parallel Unix unit tests
/// where another thread's `fork()` can transiently inherit a newly written
/// fake-Git script's writable file descriptor until its child calls `execve()`.
#[cfg(all(test, unix))]
fn spawn_command(command: &mut Command) -> io::Result<Child> {
    for attempt in 0..8 {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempt < 7 => {
                std::thread::sleep(std::time::Duration::from_millis(2 << attempt.min(3)));
            }
            Err(e) => return Err(e),
        }
    }
    command.spawn()
}

#[cfg(not(all(test, unix)))]
fn spawn_command(command: &mut Command) -> io::Result<Child> {
    command.spawn()
}

/// Spawns a configured batch Git command with piped stdin/stdout and null stderr.
fn spawn_batch(mut command: Command, name: &str) -> Result<Batch, CliError> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child =
        spawn_command(&mut command).map_err(|e| git_error(name, None, e.to_string()))?;
    let Some(stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(git_error(name, None, "Git child stdin was not piped"));
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(git_error(name, None, "Git child stdout was not piped"));
    };
    Ok(Batch {
        child,
        stdin: Some(BufWriter::new(stdin)),
        stdout: BufReader::new(stdout),
    })
}

/// Runs a configured command with input on its stdin and returns stdout.
fn execute(mut command: Command, name: &str, stdin: &[u8]) -> Result<Vec<u8>, CliError> {
    let mut child =
        spawn_command(&mut command).map_err(|e| git_error(name, None, e.to_string()))?;
    let (output_result, write_result) = match child.stdin.take() {
        Some(mut input) if !stdin.is_empty() => std::thread::scope(|scope| {
            let writer = scope.spawn(move || input.write_all(stdin));
            let output_result = child.wait_with_output();
            let write_result = writer.join();
            (output_result, write_result)
        }),
        input => {
            drop(input);
            (child.wait_with_output(), Ok(Ok(())))
        }
    };
    let output = output_result.map_err(|e| git_error(name, None, e.to_string()))?;
    if !output.status.success() {
        return Err(git_error(
            name,
            output.status.code(),
            String::from_utf8_lossy(cut_stderr(&output.stderr)).into_owned(),
        ));
    }
    match write_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {}
        Ok(Err(e)) => return Err(git_error(name, output.status.code(), e.to_string())),
        Err(_) => {
            return Err(git_error(
                name,
                output.status.code(),
                "Git stdin writer failed",
            ));
        }
    }
    Ok(output.stdout)
}

/// The first 4 KiB of Git's error output.
fn cut_stderr(stderr: &[u8]) -> &[u8] {
    stderr
        .get(..STDERR_LIMIT.min(stderr.len()))
        .unwrap_or(stderr)
}

/// Converts bytes returned by `git rev-parse --absolute-git-dir` to a host path.
fn discovery_path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| CliError::GitData("non-UTF-8 Git path"))
    }
}

/// Converts raw Git config path bytes into a [`PathBuf`].
fn hooks_path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| CliError::GitData("non-UTF-8 core.hooksPath"))
    }
}

/// Builds one `--option=<path>` argument without requiring the path to be UTF-8.
fn prefixed_os(prefix: &str, path: &Path) -> OsString {
    let mut out = OsString::from(prefix);
    out.push(path.as_os_str());
    out
}

/// Removes every environment variable that can redirect Git, and the agent key.
fn scrub_environment(command: &mut Command) {
    for variable in REMOVED_ENVIRONMENT {
        command.env_remove(variable);
    }
    command.env("GIT_TERMINAL_PROMPT", "0");
    command.env("LC_ALL", "C");
}

/// Removes every environment variable that can redirect Git and the agent key,
/// while allowing interactive terminal prompts when standard input is a TTY.
fn scrub_environment_interactive(command: &mut Command, stdin_is_tty: bool) {
    for variable in REMOVED_ENVIRONMENT {
        command.env_remove(variable);
    }
    if !stdin_is_tty {
        command.env("GIT_TERMINAL_PROMPT", "0");
    }
}

/// The variable holding the real work tree for commands from [`Git::run_in`].
pub(crate) const WORK_TREE_ENV: &str = "ORD_WORK_TREE";

/// The command name used in errors: the first plumbing argument, after any
/// leading `-c <setting>` pairs.
fn command_name(mut args: &[&OsStr]) -> String {
    while let [flag, _, rest @ ..] = args {
        if *flag != "-c" {
            break;
        }
        args = rest;
    }
    args.iter()
        .copied()
        .find(|arg| *arg != "--no-replace-objects")
        .map_or_else(
            || "git".to_owned(),
            |arg| arg.to_string_lossy().into_owned(),
        )
}

/// A [`CliError::Git`] with stderr already limited and UTF-8-lossy. The error
/// type applies `display::escape` when it is shown.
fn git_error(command: &str, status: Option<i32>, stderr: impl Into<String>) -> CliError {
    let stderr = stderr.into();
    let cut = cut_stderr(stderr.as_bytes());
    CliError::Git {
        command: command.to_owned(),
        status,
        stderr: String::from_utf8_lossy(cut).into_owned(),
    }
}

/// Selects `ORD_GIT` when set, otherwise the first executable `git` on PATH.
fn select_executable() -> Option<PathBuf> {
    if let Some(custom) = pqvcs_cli_core::env::var_os("ORD_GIT") {
        let path = PathBuf::from(custom);
        return pqvcs_cli_core::executable::is_executable(&path).then_some(path);
    }
    find_on_path()
}

/// Finds `git` on PATH, with Windows executable extensions and `Git\cmd\git.exe`
/// trampoline unwrapping when needed.
pub fn find_on_path() -> Option<PathBuf> {
    let candidate = pqvcs_cli_core::executable::find_on_path(OsStr::new("git"))?;
    #[cfg(windows)]
    let candidate = if let Some(path) = pqvcs_cli_core::env::var_os("PATH") {
        unwrap_cmd_trampoline(candidate, &path)
    } else {
        candidate
    };
    Some(candidate)
}

/// Whether `sh.exe` is already reachable on `path`.
#[cfg(any(windows, test))]
fn has_sh_on_path(path: &OsStr) -> bool {
    std::env::split_paths(path)
        .any(|directory| pqvcs_cli_core::executable::is_executable(&directory.join("sh.exe")))
}

/// Git for Windows' `Git\cmd\git.exe` is a small trampoline that starts
/// the real binary below the installation root. Use that binary directly
/// when it is present; an explicit `ORD_GIT` path never reaches this helper.
///
/// The trampoline also puts Git's bundled `usr\bin` (and so `sh`) on the
/// child's PATH. The real binary only does that itself when `MSYSTEM` is
/// unset or empty, so keep the trampoline when `MSYSTEM` is set unless
/// `sh.exe` is already on `PATH`; otherwise filters and other shell commands
/// could fail to find `sh`.
#[cfg(any(windows, test))]
fn unwrap_cmd_trampoline(candidate: PathBuf, path: &OsStr) -> PathBuf {
    if pqvcs_cli_core::env::var_os("MSYSTEM").is_some_and(|value| !value.is_empty())
        && !has_sh_on_path(path)
    {
        return candidate;
    }
    let name_matches = candidate
        .file_name()
        .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("git.exe"));
    let cmd = candidate.parent();
    let cmd_matches = cmd
        .and_then(|dir| dir.file_name())
        .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("cmd"));
    let Some(root) = cmd.and_then(|dir| dir.parent()) else {
        return candidate;
    };
    if !name_matches || !cmd_matches {
        return candidate;
    }
    for real in [
        root.join("mingw64").join("bin").join("git.exe"),
        root.join("bin").join("git.exe"),
    ] {
        if pqvcs_cli_core::executable::is_executable(&real) {
            return real;
        }
    }
    candidate
}

/// The resolved form of an executable path used as a cache key.
fn resolved_path(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Parses an all-digit decimal number.
fn digits_only(text: &str) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// Parses the decimal digits at the start of `text`.
fn digits_prefix(text: &str) -> Option<u32> {
    let end = text
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(text.len());
    (end != 0)
        .then(|| text.get(..end).and_then(|digits| digits.parse().ok()))
        .flatten()
}

#[cfg(any(test, debug_assertions))]
#[allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
pub mod test_support {
    //! Isolated Git test helpers for unit tests across `pqvcs-cli*`.

    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicU64, Ordering};

    pub use pqvcs_cli_core::env::EnvGuard;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Repository- and config-directing variables cleared for isolated test
    /// Git invocations.
    const ISOLATED_REMOVED_VARS: &[&str] = &[
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_REPLACE_REF_BASE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_DEFAULT_REF_FORMAT",
        "GIT_TEMPLATE_DIR",
    ];
    /// A temporary directory, removed on drop.
    #[derive(Debug)]
    pub struct TestDir(PathBuf);

    impl TestDir {
        /// Makes a new empty disk-backed temporary directory for one test.
        ///
        /// Uses [`pqvcs_cli_core::test_tmp::executable_root`] so executable
        /// fixture scripts and hooks remain safe when Linux `/dev/shm` is
        /// mounted `noexec`.
        pub fn new(name: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = pqvcs_cli_core::test_tmp::executable_root()
                .join(format!("pqvcs-git-test-{}-{n}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        /// Alias for [`Self::new`] expressing intent for executable fixture scripts.
        pub fn new_executable(name: &str) -> Self {
            Self::new(name)
        }

        /// The temporary directory's path.
        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Writes a fake Git script and returns its path.
    #[cfg(test)]
    pub(crate) fn fake_git(dir: &Path, name: &str, _unix: &str, _windows: &str) -> PathBuf {
        #[cfg(windows)]
        let path = dir.join(format!("{name}.bat"));
        #[cfg(not(windows))]
        let path = dir.join(name);
        #[cfg(windows)]
        fs::write(&path, _windows).unwrap();
        #[cfg(not(windows))]
        {
            fs::write(&path, _unix).unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    /// Points Git's user configuration at `home` and removes repository- and
    /// config-directing variables inherited by this test process.
    pub fn isolate_git_env(env: &mut EnvGuard, home: &Path) {
        env.set("HOME", home);
        env.set("USERPROFILE", home);
        env.set("XDG_CONFIG_HOME", home.join(".config"));
        env.set("GIT_CONFIG_NOSYSTEM", "1");
        env.set("GIT_ATTR_NOSYSTEM", "1");
        env.set("GIT_AUTHOR_NAME", "Sor Test Author");
        env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
        env.set("GIT_COMMITTER_NAME", "Sor Test Committer");
        env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
        for variable in ISOLATED_REMOVED_VARS {
            env.remove(variable);
        }
    }

    /// Runs the real Git binary in a scratch repository, applying any active
    /// thread-local environment overrides.
    pub fn real_git(dir: &Path, args: &[&str]) -> Output {
        let mut command = Command::new("git");
        pqvcs_cli_core::env::apply_to_command(&mut command);
        command.current_dir(dir).args(args).output().unwrap()
    }

    /// Single-quotes a path for a Unix shell script.
    #[cfg(all(test, not(windows)))]
    pub(crate) fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests;
