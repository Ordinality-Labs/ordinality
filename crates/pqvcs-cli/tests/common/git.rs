//! Isolated scratch Git repositories and CLI command helpers for bridge
//! integration tests.

#![allow(dead_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, OnceLock};

use super::Sor;

/// Serializes integration tests that spawn Git, as the lane requires. The
/// isolation is command-scoped (`isolate_git` never touches the process
/// environment), so the lock only orders process setup and cleanup.
pub static ENV_LOCK: Mutex<()> = Mutex::new(());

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
    ] {
        command.env_remove(variable);
    }
}

static RESOLVED_GIT: OnceLock<PathBuf> = OnceLock::new();
static GIT_VERSION_VERIFIED: OnceLock<()> = OnceLock::new();

/// Resolves the system Git executable on `PATH` once per test binary, reusing
/// `pqvcs_cli::git::binary::find_on_path` so Windows unwraps `Git\cmd\git.exe`.
fn git_executable() -> &'static Path {
    RESOLVED_GIT
        .get_or_init(|| {
            let path =
                pqvcs_cli::git::binary::find_on_path().expect("Git executable not found on PATH");
            if path.is_absolute() {
                path
            } else {
                std::path::absolute(&path).unwrap_or(path)
            }
        })
        .as_path()
}

/// Runs Git in the scratch work tree with isolated config and a fixed identity.
pub fn git(sor: &Sor, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Output {
    let mut command = Command::new(git_executable());
    command.current_dir(sor.work()).args(args);
    isolate_git(&mut command, sor);
    command.output().expect("run Git in the scratch repository")
}

/// Initializes the scratch Git repository and sets its local core.autocrlf.
pub fn init_git(sor: &Sor, autocrlf: &str) {
    GIT_VERSION_VERIFIED.get_or_init(|| {
        let version = git(sor, ["version"]);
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

    for args in [
        &["init", "--quiet", "--template="][..],
        &["config", "--local", "core.autocrlf", autocrlf],
    ] {
        let out = git(sor, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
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
