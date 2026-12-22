//! Isolated scratch Git repositories and CLI command helpers for bridge
//! integration tests.

#![allow(dead_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::LazyLock;

use super::Sor;

/// Isolates Git configuration for a Git command or a ord command that runs Git.
pub fn isolate_git(command: &mut Command, sor: &Sor) {
    command
        .env("HOME", sor.dir())
        .env("USERPROFILE", sor.dir())
        .env("XDG_CONFIG_HOME", sor.dir().join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Sor Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Sor Test Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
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
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
        "ORD_TEST_INDEX_RETRY_MS",
    ] {
        command.env_remove(variable);
    }
}

static RESOLVED_GIT: LazyLock<PathBuf> = LazyLock::new(|| {
    let path = pqvcs_cli::git::binary::find_on_path().expect("Git executable not found on PATH");
    if path.is_absolute() {
        path
    } else {
        std::path::absolute(&path).unwrap_or(path)
    }
});
static GIT_VERSION_VERIFIED: LazyLock<()> = LazyLock::new(|| {
    let version = Command::new(git_executable())
        .arg("version")
        .env("LC_ALL", "C")
        .output()
        .expect("run Git version check");
    assert!(version.status.success(), "{version:?}");
    let text = String::from_utf8_lossy(&version.stdout);
    let mut parts = text
        .strip_prefix("git version ")
        .expect("Git version prefix")
        .split('.');
    let major: u32 = parts.next().expect("Git major version").parse().unwrap();
    let minor: u32 = parts.next().expect("Git minor version").parse().unwrap();
    assert!((major, minor) >= (2, 34), "Git 2.34 required: {text}");
});

/// Resolves the system Git executable on `PATH` once per test binary, reusing
/// `pqvcs_cli::git::binary::find_on_path` so Windows unwraps `Git\cmd\git.exe`.
fn git_executable() -> &'static Path {
    RESOLVED_GIT.as_path()
}

/// Runs Git in the scratch work tree with isolated config and a fixed identity.
pub fn git(sor: &Sor, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Output {
    let mut command = Command::new(git_executable());
    command.current_dir(sor.work()).args(args);
    isolate_git(&mut command, sor);
    command.output().expect("run Git in the scratch repository")
}

/// Initializes the scratch Git repository on `branch` with an empty template
/// directory, spawning a single `git init` subprocess.
pub fn init_git_on_branch(sor: &Sor, branch: &str) {
    LazyLock::force(&GIT_VERSION_VERIFIED);

    let args = ["init", "--quiet", "--template=", "-b", branch];
    let out = git(sor, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

/// Appends raw Git config text directly to `.git/config` in `sor.work()`.
pub fn append_git_config(sor: &Sor, config: &str) {
    use std::fs::OpenOptions;
    use std::io::Write;

    OpenOptions::new()
        .append(true)
        .open(sor.work().join(".git/config"))
        .expect("open scratch .git/config")
        .write_all(config.as_bytes())
        .expect("append scratch .git/config");
}

/// Initializes the scratch Git repository on `main` and sets its local
/// `core.autocrlf` without spawning a second `git config` subprocess.
pub fn init_git(sor: &Sor, autocrlf: &str) {
    init_git_on_branch(sor, "main");
    append_git_config(sor, &format!("\n[core]\n\tautocrlf = {autocrlf}\n"));
}

/// A pre-initialized repository directory kept read-only after creation so
/// parallel cases within a shard can copy its worktree and share its key
/// directories instead of spawning per-case initialization subprocesses.
pub struct RepoTemplate {
    sor: Sor,
}

impl RepoTemplate {
    /// Builds a clean template repository in a fresh isolated environment.
    pub fn new(name: &str, init: impl FnOnce(&Sor)) -> Self {
        let sor = Sor::new(name);
        init(&sor);
        Self { sor }
    }

    /// Builds a clean template repository sharing `keys`'s key directories.
    pub fn sharing_keys(name: &str, keys: &Sor, init: impl FnOnce(&Sor)) -> Self {
        let sor = Sor::sharing_keys(name, keys);
        init(&sor);
        Self { sor }
    }

    /// The underlying read-only template environment.
    pub fn sor(&self) -> &Sor {
        &self.sor
    }

    /// Instantiates a fresh case environment by copying the template worktree
    /// and sharing the template's key directories.
    pub fn instantiate(&self, name: &str) -> Sor {
        let sor = Sor::sharing_keys(name, &self.sor);
        super::fixture::copy_dir(&self.sor.work(), &sor.work());
        sor
    }
}

pub fn sor_command(sor: &Sor, args: &[&str]) -> Command {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.env_remove("ORD_GIT");
    command
}

pub fn ok(mut command: Command) -> Output {
    let out = command.output().unwrap();
    assert!(out.status.success(), "{command:?}: {out:?}");
    out
}

pub fn git_ok(sor: &Sor, args: &[&str]) -> Vec<u8> {
    let out = git(sor, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}
