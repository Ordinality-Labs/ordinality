//! Isolated scratch Git repositories and CLI command helpers for bridge
//! integration tests.

#![allow(dead_code)]

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::LazyLock;

use pqvcs_cli::git::config::{AutoCrlf, Eol};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;

use super::{checked_args, Sor};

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
pub fn git_executable() -> &'static Path {
    RESOLVED_GIT.as_path()
}

/// Verifies once per test binary that the resolved Git executable is at least
/// version 2.34.
pub fn verify_git_version() {
    LazyLock::force(&GIT_VERSION_VERIFIED);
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
    verify_git_version();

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

/// Runs Git in the scratch work tree with isolated config and `input` piped to
/// standard input.
pub fn git_stdin<I, S>(sor: &Sor, args: I, input: &[u8]) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(git_executable());
    command
        .current_dir(sor.work())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_git(&mut command, sor);
    let mut child = command.spawn().expect("spawn Git with piped input");
    child
        .stdin
        .take()
        .expect("Git stdin")
        .write_all(input)
        .expect("write Git stdin");
    child.wait_with_output().expect("wait for Git")
}

/// Runs Git in the scratch work tree, asserts success, and returns trimmed UTF-8 stdout.
pub fn git_text(sor: &Sor, args: &[&str]) -> String {
    String::from_utf8(git_ok(sor, args))
        .unwrap()
        .trim()
        .to_owned()
}

/// Runs `ord` with isolated Git environment and asserts success.
pub fn sor_ok(sor: &Sor, args: &[&str]) {
    let mut command = sor_command(sor, args);
    checked_args(command.output().unwrap(), args);
}

/// Iterates over decoded [`GitSyncRecord`] outputs for all Git import/export
/// Operations in `index`.
pub fn sync_records<'a>(
    repo: &'a Repo,
    index: &'a OpIndex,
) -> impl Iterator<Item = GitSyncRecord> + 'a {
    index
        .ops()
        .iter()
        .zip(index.records())
        .filter(|(op, _)| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(move |(_, stored)| {
            let op = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            GitSyncRecord::decode(&repo.store().get(&op.outputs[1]).unwrap()).unwrap()
        })
}

#[derive(Clone, Copy, Debug)]
pub enum AutoCrlfSpec {
    False,
    True,
    Input,
}

impl AutoCrlfSpec {
    pub fn git(self) -> &'static str {
        match self {
            Self::False => "false",
            Self::True => "true",
            Self::Input => "input",
        }
    }

    pub fn convert(self) -> AutoCrlf {
        match self {
            Self::False => AutoCrlf::False,
            Self::True => AutoCrlf::True,
            Self::Input => AutoCrlf::Input,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum EolSpec {
    Native,
    Lf,
    Crlf,
}

impl EolSpec {
    pub fn git(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Lf => "lf",
            Self::Crlf => "crlf",
        }
    }

    pub fn convert(self) -> Eol {
        match self {
            Self::Native => Eol::Native,
            Self::Lf => Eol::Lf,
            Self::Crlf => Eol::Crlf,
        }
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn target_profile_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    if let Some(deps_dir) = exe.parent() {
        if deps_dir.file_name().is_some_and(|name| name == "deps") {
            if let Some(profile_dir) = deps_dir.parent() {
                return profile_dir.to_path_buf();
            }
        }
    }
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.file_name().is_some_and(|name| name == "debug") {
            return ancestor.to_path_buf();
        }
    }
    workspace_root().join("target/debug")
}

/// Locates a helper binary from `pqvcs-test-git-shim` (e.g. `race_git` or
/// `fake_git`), building it on demand if invoked via a single-package test run.
pub fn test_git_shim(name: &str) -> PathBuf {
    let nextest_var = format!("NEXTEST_BIN_EXE_{name}");
    let cargo_var = format!("CARGO_BIN_EXE_{name}");
    if let Some(path) = std::env::var_os(&nextest_var).or_else(|| std::env::var_os(&cargo_var)) {
        return PathBuf::from(path);
    }
    let filename = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let binary = target_profile_dir().join(filename);
    if !binary.is_file() {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let status = Command::new(cargo)
            .args([
                "build",
                "--locked",
                "-p",
                "pqvcs-test-git-shim",
                "--bin",
                name,
            ])
            .current_dir(workspace_root())
            .status()
            .unwrap();
        assert!(
            status.success(),
            "cargo build --locked -p pqvcs-test-git-shim --bin {name} failed"
        );
    }
    assert!(
        binary.is_file(),
        "{name} binary is missing at {}",
        binary.display()
    );
    binary
}
