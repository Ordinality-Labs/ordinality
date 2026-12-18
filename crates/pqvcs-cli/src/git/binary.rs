//! Git executable discovery and plumbing commands.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use crate::CliError;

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
const REMOVED_ENVIRONMENT: &[&str] = &[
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

/// The Git binary and the repository it is configured to work on.
#[derive(Debug)]
pub struct Git {
    exe: PathBuf,
    version: (u32, u32, u32),
    git_dir: PathBuf,
    common_dir: PathBuf,
    work_tree: PathBuf,
}

/// Git directories resolved from `<root>/.git` without spawning a Git process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedGitDirs {
    /// The per-worktree Git directory (for `HEAD`, `index`, operation markers).
    pub(crate) git_dir: PathBuf,
    /// The shared common Git directory (for `objects`, `refs`, `config`, `info/*`, `shallow`).
    pub(crate) common_dir: PathBuf,
    /// Whether `<root>/.git` is a gitfile resolving to a linked worktree.
    pub(crate) is_linked_worktree: bool,
}

/// Why a usable Git binary could not be selected for this command.
#[derive(Debug)]
pub struct Unavailable(
    /// The reason Git is unavailable.
    pub &'static str,
);

/// A long-running Git child with piped input and output.
///
/// The child implements [`Read`] and [`Write`]. Its standard error is null:
/// batch protocols report protocol errors on standard output, and an unpiped
/// error stream cannot deadlock the child while the Bridge is waiting for an
/// answer. Dropping the child closes its input and terminates it if it does
/// not exit by itself.
#[derive(Debug)]
pub struct Batch {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl Read for Batch {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl Write for Batch {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stdin.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stdin.flush()
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type GitVersion = (u32, u32, u32);
type VersionCache = BTreeMap<PathBuf, GitVersion>;

/// Verified Git versions cached per resolved executable path for this process.
static VERIFIED_VERSIONS: OnceLock<Mutex<VersionCache>> = OnceLock::new();

fn process_version_cache() -> &'static Mutex<VersionCache> {
    VERIFIED_VERSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn cached_process_version(exe: &Path) -> Option<GitVersion> {
    process_version_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(exe)
        .copied()
}

fn cache_process_version(exe: PathBuf, version: GitVersion) {
    process_version_cache()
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
        let default_git_dir = root.join(".git");
        let mut git = Git {
            exe,
            version: (0, 0, 0),
            git_dir: default_git_dir.clone(),
            common_dir: default_git_dir,
            work_tree: root,
        };
        let version = if let Some(version) = cached_version.filter(|&v| v >= MINIMUM_VERSION) {
            cache_process_version(git.exe.clone(), version);
            version
        } else {
            let output = git
                .run(&[OsStr::new("version")], b"")
                .map_err(|_| Unavailable("git version failed"))?;
            let version = parse_version(&output).ok_or(Unavailable("unrecognized git version"))?;
            if version < MINIMUM_VERSION {
                return Err(Unavailable("git older than 2.34"));
            }
            cache_process_version(git.exe.clone(), version);
            version
        };
        git.version = version;
        if fs::symlink_metadata(&git.git_dir).is_ok_and(|meta| meta.is_file()) {
            if let Ok(Some((git_dir, common_dir))) = git.discover_dirs() {
                git.git_dir = git_dir;
                git.common_dir = common_dir;
            }
        }
        Ok(git)
    }

    /// The repository's per-worktree Git directory.
    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// The repository's shared common Git directory.
    pub fn common_dir(&self) -> &Path {
        &self.common_dir
    }

    /// The repository's working tree directory.
    pub fn work_tree(&self) -> &Path {
        &self.work_tree
    }

    /// Runs one Git command, writing `stdin` and returning its standard output.
    pub fn run(&self, args: &[&OsStr], stdin: &[u8]) -> Result<Vec<u8>, CliError> {
        let mut command = self.command(args);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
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
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let name = command_name(args);
        execute(command, &name, stdin)
    }

    /// Starts a Git child for batch requests.
    pub fn batch(&self, args: &[&OsStr]) -> Result<Batch, CliError> {
        let name = command_name(args);
        let mut command = self.command(args);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child =
            spawn_command(&mut command).map_err(|e| git_error(&name, None, e.to_string()))?;
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(git_error(&name, None, "Git child stdin was not piped"));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(git_error(&name, None, "Git child stdout was not piped"));
        };
        Ok(Batch {
            child,
            stdin,
            stdout,
        })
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
    /// repository, so Git applies its `safe.directory` ownership check.
    pub(crate) fn check_discovery(&self) -> Result<(), CliError> {
        self.discover_dirs().map(|_| ())
    }

    /// Runs `git rev-parse --path-format=absolute --git-dir --git-common-dir`
    /// in the work tree without naming `--git-dir`, so Git applies its
    /// `safe.directory` ownership check and resolves both directories.
    pub(crate) fn discover_dirs(&self) -> Result<Option<(PathBuf, PathBuf)>, CliError> {
        let args = [
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--git-dir"),
            OsStr::new("--git-common-dir"),
        ];
        let mut command = Command::new(&self.exe);
        command
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        match execute(command, "rev-parse", b"") {
            Ok(stdout) => Ok(parse_discovered_dirs(&stdout)),
            Err(CliError::Git { stderr, .. })
                if stderr.to_ascii_lowercase().contains("dubious ownership") =>
            {
                Err(CliError::GitOwnershipRefused(stderr))
            }
            Err(error) => Err(error),
        }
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
        crate::env::apply_to_command(&mut command);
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
        crate::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        command
    }
}

/// The Git executable the next lookup would use, resolved like [`Git::find`]
/// resolves it, without starting the executable.
pub(crate) fn selected_executable() -> Option<PathBuf> {
    select_executable().map(|path| resolved_path(&path))
}

/// Resolves `<root>/.git` and any linked-worktree `commondir` without
/// spawning a Git process.
pub(crate) fn resolve_dot_git(root: &Path) -> Option<ResolvedGitDirs> {
    let dot_git = root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(ResolvedGitDirs {
            git_dir: dot_git.clone(),
            common_dir: dot_git,
            is_linked_worktree: false,
        });
    }
    if !meta.is_file() {
        return None;
    }
    let raw = fs::read(&dot_git).ok()?;
    let target = parse_gitfile_target(&raw)?;
    let git_dir = if target.is_absolute() {
        normalize_path(&target)
    } else {
        normalize_path(&root.join(target))
    };
    if !git_dir.is_dir() {
        return None;
    }
    let commondir_path = git_dir.join("commondir");
    match fs::symlink_metadata(&commondir_path) {
        Ok(cm) if cm.is_file() => {
            let common_raw = fs::read(&commondir_path).ok()?;
            let common_target = parse_single_line_path(&common_raw)?;
            let common_dir = if common_target.is_absolute() {
                normalize_path(&common_target)
            } else {
                normalize_path(&git_dir.join(common_target))
            };
            if !common_dir.is_dir() {
                return None;
            }
            let is_linked_worktree = !same_dir(&git_dir, &common_dir);
            Some(ResolvedGitDirs {
                git_dir,
                common_dir,
                is_linked_worktree,
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(ResolvedGitDirs {
            git_dir: git_dir.clone(),
            common_dir: git_dir,
            is_linked_worktree: false,
        }),
        _ => None,
    }
}

/// Whether `(git_dir, common_dir)` represent a valid linked Git worktree
/// (`git_dir != common_dir` with a `commondir` file inside `git_dir`).
pub(crate) fn is_linked_worktree_dirs(git_dir: &Path, common_dir: &Path) -> bool {
    !same_dir(git_dir, common_dir)
        && fs::symlink_metadata(git_dir.join("commondir")).is_ok_and(|meta| meta.is_file())
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => normalize_path(a) == normalize_path(b),
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push(component);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn parse_discovered_dirs(stdout: &[u8]) -> Option<(PathBuf, PathBuf)> {
    let mut lines = stdout
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty());
    let git_dir = bytes_to_path(lines.next()?)?;
    let common_dir = bytes_to_path(lines.next()?)?;
    if lines.next().is_some() {
        return None;
    }
    Some((git_dir, common_dir))
}

fn parse_gitfile_target(bytes: &[u8]) -> Option<PathBuf> {
    let trimmed = bytes
        .strip_suffix(b"\n")
        .unwrap_or(bytes)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| bytes.strip_suffix(b"\n").unwrap_or(bytes));
    if trimmed.contains(&b'\n') {
        return None;
    }
    let rest = trimmed.strip_prefix(b"gitdir:")?;
    let rest = rest.trim_ascii_start();
    if rest.is_empty() {
        return None;
    }
    bytes_to_path(rest)
}

fn parse_single_line_path(bytes: &[u8]) -> Option<PathBuf> {
    let trimmed = bytes
        .strip_suffix(b"\n")
        .unwrap_or(bytes)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| bytes.strip_suffix(b"\n").unwrap_or(bytes));
    if trimmed.is_empty() || trimmed.contains(&b'\n') {
        return None;
    }
    bytes_to_path(trimmed)
}

#[cfg(unix)]
fn bytes_to_path(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    Some(PathBuf::from(OsStr::from_bytes(bytes)))
}

#[cfg(not(unix))]
fn bytes_to_path(bytes: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(bytes).ok().map(PathBuf::from)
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

/// Runs a configured command with input on its stdin and returns stdout.
fn execute(mut command: Command, name: &str, stdin: &[u8]) -> Result<Vec<u8>, CliError> {
    let mut child =
        spawn_command(&mut command).map_err(|e| git_error(name, None, e.to_string()))?;
    let input = child.stdin.take();
    let (output_result, write_result) = match input {
        Some(mut input) => std::thread::scope(|scope| {
            let writer = scope.spawn(move || input.write_all(stdin));
            let output_result = child.wait_with_output();
            let write_result = writer.join();
            (output_result, write_result)
        }),
        None => (child.wait_with_output(), Ok(Ok(()))),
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

/// The variable holding the real work tree for commands from [`Git::run_in`].
pub const WORK_TREE_ENV: &str = "ORD_WORK_TREE";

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
    if let Some(custom) = crate::env::var_os("ORD_GIT") {
        let path = PathBuf::from(custom);
        return is_executable(&path).then_some(path);
    }
    find_on_path()
}

/// Finds `git` on PATH, with Windows executable extensions and `Git\cmd\git.exe`
/// trampoline unwrapping when needed.
pub fn find_on_path() -> Option<PathBuf> {
    let path = crate::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        for name in executable_names() {
            let candidate = directory.join(&name);
            if is_executable(&candidate) {
                #[cfg(windows)]
                let candidate = unwrap_cmd_trampoline(candidate);
                return Some(candidate);
            }
        }
    }
    None
}

/// Git for Windows' `Git\cmd\git.exe` is a small trampoline that starts
/// the real binary below the installation root. Use that binary directly
/// when it is present; an explicit `ORD_GIT` path never reaches this helper.
///
/// The trampoline also puts Git's bundled `usr\bin` (and so `sh`) on the
/// child's PATH. The real binary only does that itself when `MSYSTEM` is
/// unset or empty, so keep the trampoline when `MSYSTEM` is set; otherwise
/// filters and other shell commands could fail to find `sh`.
#[cfg(windows)]
fn unwrap_cmd_trampoline(candidate: PathBuf) -> PathBuf {
    if crate::env::var_os("MSYSTEM").is_some_and(|value| !value.is_empty()) {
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
        if is_executable(&real) {
            return real;
        }
    }
    candidate
}

/// Candidate executable names in PATHEXT order on Windows, or just `git`.
#[cfg(windows)]
fn executable_names() -> Vec<OsString> {
    let mut names = vec![OsString::from("git")];
    let pathext =
        crate::env::var_os("PATHEXT").unwrap_or_else(|| OsString::from(".COM;.EXE;.BAT;.CMD"));
    for extension in pathext.to_string_lossy().split(';') {
        if extension.is_empty() {
            continue;
        }
        let mut name = OsString::from("git");
        name.push(extension);
        names.push(name);
    }
    names
}

/// Candidate executable names on non-Windows platforms.
#[cfg(not(windows))]
fn executable_names() -> Vec<OsString> {
    vec![OsString::from("git")]
}

/// Whether `path` names an executable file.
fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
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

#[cfg(test)]
pub(crate) mod test_support {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(crate) use crate::env::EnvGuard;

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
    pub(crate) struct TestDir(PathBuf);

    impl TestDir {
        /// Makes a new empty temporary directory for one test.
        pub(crate) fn new(name: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("pqvcs-git-test-{}-{n}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        /// The temporary directory's path.
        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Writes a fake Git script and returns its path.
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
    pub(crate) fn isolate_git_env(env: &mut EnvGuard, home: &Path) {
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
    pub(crate) fn real_git(dir: &Path, args: &[&str]) -> Output {
        let mut command = Command::new("git");
        crate::env::apply_to_command(&mut command);
        command.current_dir(dir).args(args).output().unwrap()
    }

    /// Single-quotes a path for a Unix shell script.
    #[cfg(not(windows))]
    pub(crate) fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{fake_git, isolate_git_env, real_git, EnvGuard, TestDir};
    use super::*;
    use std::fs;

    /// A fake Git that prints a version for `version` and otherwise reports
    /// whether selected variables are present in its environment.
    fn env_probe_git(dir: &Path) -> PathBuf {
        fake_git(
            dir,
            "git",
            r#"#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = "version" ]; then
        echo 'git version 2.40.0'
        exit 0
    fi
done
if [ "${GIT_DIR+x}" = x ]; then echo GIT_DIR=present; else echo GIT_DIR=absent; fi
if [ "${GIT_INDEX_FILE+x}" = x ]; then echo GIT_INDEX_FILE=present; else echo GIT_INDEX_FILE=absent; fi
if [ "${GIT_CONFIG_PARAMETERS+x}" = x ]; then echo GIT_CONFIG_PARAMETERS=present; else echo GIT_CONFIG_PARAMETERS=absent; fi
if [ "${GIT_CONFIG+x}" = x ]; then echo GIT_CONFIG=present; else echo GIT_CONFIG=absent; fi
if [ "${GIT_CONFIG_GLOBAL+x}" = x ]; then echo GIT_CONFIG_GLOBAL=present; else echo GIT_CONFIG_GLOBAL=absent; fi
if [ "${GIT_CONFIG_SYSTEM+x}" = x ]; then echo GIT_CONFIG_SYSTEM=present; else echo GIT_CONFIG_SYSTEM=absent; fi
if [ "${ORD_AGENT_KEY+x}" = x ]; then echo ORD_AGENT_KEY=present; else echo ORD_AGENT_KEY=absent; fi
"#,
            "@echo off\r\n:scan\r\nif \"%~1\"==\"\" goto probe\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nshift\r\ngoto scan\r\n:probe\r\nif defined GIT_DIR (echo GIT_DIR=present) else (echo GIT_DIR=absent)\r\nif defined GIT_INDEX_FILE (echo GIT_INDEX_FILE=present) else (echo GIT_INDEX_FILE=absent)\r\nif defined GIT_CONFIG_PARAMETERS (echo GIT_CONFIG_PARAMETERS=present) else (echo GIT_CONFIG_PARAMETERS=absent)\r\nif defined GIT_CONFIG (echo GIT_CONFIG=present) else (echo GIT_CONFIG=absent)\r\nif defined GIT_CONFIG_GLOBAL (echo GIT_CONFIG_GLOBAL=present) else (echo GIT_CONFIG_GLOBAL=absent)\r\nif defined GIT_CONFIG_SYSTEM (echo GIT_CONFIG_SYSTEM=present) else (echo GIT_CONFIG_SYSTEM=absent)\r\nif defined ORD_AGENT_KEY (echo ORD_AGENT_KEY=present) else (echo ORD_AGENT_KEY=absent)\r\n",
        )
    }

    /// Initializes a scratch Git repository.
    fn init_git(root: &Path) {
        fs::create_dir_all(root).unwrap();
        let init = real_git(root, &["init", "--quiet", "--template="]);
        assert!(init.status.success(), "{init:?}");
    }

    #[test]
    fn git_older_than_2_34_is_unavailable() {
        let dir = TestDir::new("old-git");
        let fake = fake_git(
            dir.path(),
            "git",
            "#!/bin/sh\necho 'git version 2.33.0'\n",
            "@echo off\r\necho git version 2.33.0\r\n",
        );
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &fake);
        let root = dir.path().join("repo");
        fs::create_dir(&root).unwrap();
        let found = Git::find(&root);
        assert!(matches!(found, Err(Unavailable("git older than 2.34"))));
    }

    #[test]
    fn redirecting_git_environment_does_not_reach_child() {
        let dir = TestDir::new("git-env");
        let fake = env_probe_git(dir.path());
        let root = dir.path().join("repo");
        fs::create_dir(&root).unwrap();
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &fake);
        env.set("GIT_DIR", dir.path().join("wrong-git"));
        env.set("GIT_INDEX_FILE", dir.path().join("wrong-index"));
        env.set("GIT_CONFIG_PARAMETERS", "'core.answer=wrong'");
        env.set("GIT_CONFIG", dir.path().join("wrong-config"));
        env.set("GIT_CONFIG_GLOBAL", dir.path().join("wrong-global"));
        env.set("GIT_CONFIG_SYSTEM", dir.path().join("wrong-system"));

        let git = Git::find(&root).unwrap();
        let output = git.run(&[OsStr::new("probe")], b"").unwrap();
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("GIT_DIR=absent"), "{text}");
        assert!(text.contains("GIT_INDEX_FILE=absent"), "{text}");
        assert!(text.contains("GIT_CONFIG_PARAMETERS=absent"), "{text}");
        assert!(text.contains("GIT_CONFIG=absent"), "{text}");
        assert!(text.contains("GIT_CONFIG_GLOBAL=absent"), "{text}");
        assert!(text.contains("GIT_CONFIG_SYSTEM=absent"), "{text}");
    }

    #[test]
    fn git_bridge_reads_scoped_home_config_after_scrubbing_global_override() {
        let dir = TestDir::new("scoped-global-config");
        let home = TestDir::new("scoped-global-config-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let attributes = home.path().join("attributes");
        let encoded_attributes = attributes.to_string_lossy().replace('\\', "\\\\");
        fs::write(
            home.path().join(".gitconfig"),
            format!(
                "[core]\nattributesFile = \"{encoded_attributes}\"\nautocrlf = true\n[user]\nname = scoped agent\n"
            ),
        )
        .unwrap();
        env.set("GIT_CONFIG_GLOBAL", dir.path().join("wrong-global"));
        let root = dir.path().join("repo");
        init_git(&root);

        let git = Git::find(&root).unwrap();
        let output = git
            .run(
                &[
                    OsStr::new("config"),
                    OsStr::new("--global"),
                    OsStr::new("user.name"),
                ],
                b"",
            )
            .unwrap();
        assert_eq!(output, b"scoped agent\n");
        let output = git
            .run(
                &[
                    OsStr::new("config"),
                    OsStr::new("--global"),
                    OsStr::new("core.attributesFile"),
                ],
                b"",
            )
            .unwrap();
        assert_eq!(output, format!("{}\n", attributes.display()).as_bytes());
        let output = git
            .run(
                &[
                    OsStr::new("config"),
                    OsStr::new("--global"),
                    OsStr::new("core.autocrlf"),
                ],
                b"",
            )
            .unwrap();
        assert_eq!(output, b"true\n");
    }

    #[test]
    fn sor_agent_key_does_not_reach_child() {
        let dir = TestDir::new("agent-key-env");
        let fake = env_probe_git(dir.path());
        let root = dir.path().join("repo");
        fs::create_dir(&root).unwrap();
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &fake);
        env.set("ORD_AGENT_KEY", "secret-test-key");

        let git = Git::find(&root).unwrap();
        let output = git.run(&[OsStr::new("probe")], b"").unwrap();
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("ORD_AGENT_KEY=absent"), "{text}");
    }

    #[test]
    fn bridge_uses_the_null_device_for_hooks() {
        let dir = TestDir::new("hooks-path");
        let root = dir.path().join("repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("ORD_GIT");
        init_git(&root);

        let git = Git::find(&root).unwrap();
        let args = ["config", "-z", "--get", "core.hooksPath"].map(OsStr::new);
        #[cfg(not(windows))]
        let expected = b"/dev/null\0";
        #[cfg(windows)]
        let expected = b"\\\\.\\NUL\0";
        assert_eq!(git.run(&args, b"").unwrap(), expected);
    }

    #[test]
    fn reference_transaction_hook_does_not_run_for_update_ref() {
        let dir = TestDir::new("hooks-off");
        let root = dir.path().join("repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("ORD_GIT");
        init_git(&root);
        for args in [
            &["config", "user.name", "Sor Test Committer"][..],
            &["config", "user.email", "committer@ord.invalid"][..],
            &["commit", "--allow-empty", "-m", "initial"][..],
        ] {
            let out = real_git(&root, args);
            assert!(out.status.success(), "git {args:?}: {out:?}");
        }

        let hooks = root.join(".git").join("hooks");
        fs::create_dir_all(&hooks).unwrap();
        let hook = hooks.join("reference-transaction");
        fs::write(&hook, "#!/bin/sh\necho ran > reference-hook-ran\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let control = real_git(&root, &["update-ref", "refs/heads/control", "HEAD"]);
        assert!(control.status.success(), "{control:?}");
        assert!(root.join("reference-hook-ran").exists());
        fs::remove_file(root.join("reference-hook-ran")).unwrap();

        let git = Git::find(&root).unwrap();
        let head = real_git(&root, &["rev-parse", "HEAD"]);
        assert!(head.status.success(), "{head:?}");
        let head = String::from_utf8(head.stdout).unwrap().trim().to_owned();
        let head_os = OsStr::new(&head);
        git.run(
            &[
                OsStr::new("update-ref"),
                OsStr::new("refs/heads/bridge-test"),
                head_os,
            ],
            b"",
        )
        .unwrap();
        assert!(!root.join("reference-hook-ran").exists());
    }

    #[test]
    fn batch_reads_cat_file_response() {
        let dir = TestDir::new("batch");
        let root = dir.path().join("repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("ORD_GIT");
        init_git(&root);

        let git = Git::find(&root).unwrap();
        let hash = git
            .run(
                &[
                    OsStr::new("hash-object"),
                    OsStr::new("-w"),
                    OsStr::new("--stdin"),
                ],
                b"hello",
            )
            .unwrap();
        let hash = String::from_utf8(hash).unwrap().trim().to_owned();
        let mut batch = git
            .batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])
            .unwrap();
        batch.write_all(hash.as_bytes()).unwrap();
        batch.write_all(b"\n").unwrap();
        batch.flush().unwrap();
        let expected = format!("{hash} blob 5\nhello\n");
        let mut answer = vec![0; expected.len()];
        batch.read_exact(&mut answer).unwrap();
        assert_eq!(answer, expected.as_bytes());
    }

    #[test]
    fn find_caches_verified_version_per_resolved_executable() {
        let dir = TestDir::new("find-version-cache");
        let root = dir.path().join("repo");
        fs::create_dir(&root).unwrap();
        let count_a = dir.path().join("count-a");
        let count_b = dir.path().join("count-b");
        #[cfg(not(windows))]
        let make_counting_git = |name: &str, version: &str, log: &Path| {
            let log_quoted = super::test_support::shell_quote(log);
            fake_git(
                dir.path(),
                name,
                &format!("#!/bin/sh\necho x >> {log_quoted}\necho 'git version {version}'\n"),
                "",
            )
        };
        #[cfg(windows)]
        let make_counting_git = |name: &str, version: &str, log: &Path| {
            let log_str = log.to_string_lossy();
            fake_git(
                dir.path(),
                name,
                "",
                &format!("@echo off\r\necho x>>\"{log_str}\"\r\necho git version {version}\r\n"),
            )
        };
        let git_a = make_counting_git("git-a", "2.41.0", &count_a);
        let git_b = make_counting_git("git-b", "2.42.1", &count_b);

        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &git_a);
        let first = Git::find(&root).unwrap();
        let second = Git::find(&root).unwrap();
        assert_eq!(first.version(), (2, 41, 0));
        assert_eq!(second.version(), (2, 41, 0));
        assert_eq!(
            fs::read_to_string(&count_a).unwrap().lines().count(),
            1,
            "second Git::find for the same executable should hit the in-process cache"
        );

        env.set("ORD_GIT", &git_b);
        let other = Git::find(&root).unwrap();
        assert_eq!(other.version(), (2, 42, 1));
        assert_eq!(
            fs::read_to_string(&count_b).unwrap().lines().count(),
            1,
            "switching ORD_GIT to a different executable must probe the new binary"
        );
    }

    #[cfg(windows)]
    #[test]
    fn path_entry_with_spaces_works() {
        let dir = TestDir::new("path spaces");
        let bin = dir.path().join("bin with spaces");
        fs::create_dir(&bin).unwrap();
        fake_git(
            &bin,
            "git",
            "#!/bin/sh\necho 'git version 2.34.0'\n",
            "@echo off\r\necho git version 2.34.0\r\n",
        );
        let root = dir.path().join("repo");
        fs::create_dir(&root).unwrap();
        let mut env = EnvGuard::new();
        env.remove("ORD_GIT");
        env.set("PATH", &bin);
        env.set("PATHEXT", ".COM;.EXE;.BAT;.CMD");

        let git = Git::find(&root).unwrap();
        assert_eq!(git.version(), (2, 34, 0));
    }

    #[cfg(windows)]
    #[test]
    fn git_for_windows_cmd_trampoline_is_unwrapped() {
        let dir = TestDir::new("cmd trampoline");
        let installation = dir.path().join("Git");
        let cmd = installation.join("cmd");
        let mingw_bin = installation.join("mingw64").join("bin");
        fs::create_dir_all(&cmd).unwrap();
        fs::create_dir_all(&mingw_bin).unwrap();
        fs::write(cmd.join("git.exe"), b"trampoline").unwrap();
        fs::write(mingw_bin.join("git.exe"), b"real").unwrap();
        let mut env = EnvGuard::new();
        env.remove("ORD_GIT");
        env.remove("MSYSTEM");
        env.set("PATH", &cmd);
        env.set("PATHEXT", ".EXE");

        assert_eq!(find_on_path(), Some(mingw_bin.join("git.exe")));
    }

    #[test]
    fn find_and_resolve_dot_git_handle_linked_worktree() {
        let dir = TestDir::new("linked-worktree-find");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("ORD_GIT");
        let main_root = dir.path().join("main");
        let wt_root = dir.path().join("wt");
        init_git(&main_root);
        let commit = real_git(
            &main_root,
            &["commit", "--allow-empty", "-qm", "initial commit"],
        );
        assert!(commit.status.success(), "{commit:?}");
        let add = real_git(
            &main_root,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat",
                wt_root.to_str().unwrap(),
            ],
        );
        assert!(add.status.success(), "{add:?}");

        let git = Git::find(&wt_root).unwrap();
        assert_ne!(git.git_dir(), git.common_dir());
        assert_eq!(
            fs::canonicalize(git.common_dir()).unwrap(),
            fs::canonicalize(main_root.join(".git")).unwrap()
        );
        assert!(is_linked_worktree_dirs(git.git_dir(), git.common_dir()));

        let resolved = resolve_dot_git(&wt_root).unwrap();
        assert!(resolved.is_linked_worktree);
        assert_eq!(
            fs::canonicalize(&resolved.git_dir).unwrap(),
            fs::canonicalize(git.git_dir()).unwrap()
        );
        assert_eq!(
            fs::canonicalize(&resolved.common_dir).unwrap(),
            fs::canonicalize(git.common_dir()).unwrap()
        );

        let main_resolved = resolve_dot_git(&main_root).unwrap();
        assert!(!main_resolved.is_linked_worktree);
        assert_eq!(main_resolved.git_dir, main_resolved.common_dir);
    }

    #[test]
    fn resolve_dot_git_distinguishes_non_worktree_gitfile() {
        let dir = TestDir::new("non-worktree-gitfile");
        let backing = dir.path().join("backing-git");
        fs::create_dir_all(&backing).unwrap();
        let root = dir.path().join("sub");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", backing.display()),
        )
        .unwrap();

        let resolved = resolve_dot_git(&root).unwrap();
        assert!(!resolved.is_linked_worktree);
        assert_eq!(resolved.git_dir, resolved.common_dir);
    }
}
