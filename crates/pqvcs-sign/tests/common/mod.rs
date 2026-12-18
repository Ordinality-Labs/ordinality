//! Helpers shared by the CLI test files. Each test file includes this with
//! `mod common;`.
//!
//! - [`TestDir`]: a temporary directory made by hand, as in
//!   `crates/pqvcs-kernel/tests/test_dir.rs` (no `tempfile` crate is pinned).
//! - [`Tool`]: runs the `pqvcs-sign` binary with an isolated environment.
//! - [`StandInGh`] (Unix only): the Stand_In_Gh from the design, a shell
//!   script named `gh` that records every call instead of reaching GitHub.

#![allow(dead_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A directory under the system temp dir, unique to this process and call,
/// removed on drop.
pub struct TestDir(PathBuf);

impl TestDir {
    /// Creates `<temp>/pqvcs-sign-<name>-<pid>-<n>`.
    pub fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("pqvcs-sign-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `pqvcs-sign` binary Cargo built for this test run.
pub fn binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-sign")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-sign"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-sign")))
}

/// Runs `pqvcs-sign` in an isolated environment inside one [`TestDir`]:
///
/// - `PQVCS_SIGNING_KEY`, `PQVCS_SIGN_KEY_DIR` and `CI` removed, so the
///   caller's key and CI runners' `CI=true` never leak in;
/// - `HOME`, `XDG_DATA_HOME` and `LOCALAPPDATA` set to directories inside it,
///   so a laptop key is only ever created there;
/// - the working directory set to it.
pub struct Tool {
    dir: TestDir,
}

impl Tool {
    /// A fresh isolated environment.
    pub fn new(name: &str) -> Self {
        let dir = TestDir::new(name);
        for sub in ["home", "xdg-data", "localappdata"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir }
    }

    /// The directory everything happens in.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// `HOME` for the tool.
    pub fn home(&self) -> PathBuf {
        self.dir().join("home")
    }

    /// `XDG_DATA_HOME` for the tool.
    pub fn xdg_data_home(&self) -> PathBuf {
        self.dir().join("xdg-data")
    }

    /// `LOCALAPPDATA` for the tool.
    pub fn local_app_data(&self) -> PathBuf {
        self.dir().join("localappdata")
    }

    /// A command for the binary with the isolated environment and `args`.
    /// Callers may add or remove more variables before running it.
    pub fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(binary());
        cmd.args(args)
            .current_dir(self.dir())
            .env_remove("ORD_SIGNING_KEY")
            .env_remove("ORD_SIGN_KEY_DIR")
            .env_remove("PQVCS_SIGNING_KEY")
            .env_remove("PQVCS_SIGN_KEY_DIR")
            .env_remove("CI")
            .env("HOME", self.home())
            .env("XDG_DATA_HOME", self.xdg_data_home())
            .env("LOCALAPPDATA", self.local_app_data());
        cmd
    }

    /// Runs the binary with `args` and returns its output (standard input is empty).
    pub fn run<I, S>(&self, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command(args).output().unwrap()
    }
}

/// The Stand_In_Gh script (design, "Testing without publishing").
///
/// Each call appends to `$STAND_IN_GH_RECORD` its arguments, one per line,
/// then a line `env PQVCS_SIGNING_KEY=<set|unset> INPUT_KEY=<set|unset>`, then
/// `---`. It saves its standard input to `$STAND_IN_GH_RECORD.stdin.<n>`,
/// where `<n>` counts calls from 1 (empty when standard input is a terminal).
/// `secret list` prints the names in `$STAND_IN_GH_SECRETS`, one per line.
/// `release view` exits 1 when `STAND_IN_GH_NO_RELEASE` is set, else 0. A call
/// whose first two arguments, joined by a space, equal `STAND_IN_GH_FAIL`
/// (for example `secret set`) prints `stand-in gh: failing as asked` on
/// standard error and exits 1. Every other call exits 0 and changes nothing.
pub const STAND_IN_GH_SCRIPT: &str = r#"#!/bin/sh
# Stand_In_Gh: records each call instead of reaching GitHub.
set -eu
record="${STAND_IN_GH_RECORD:?STAND_IN_GH_RECORD is not set}"
touch "$record"
n=$(grep -c '^---$' "$record" || true)
n=$((n + 1))
for arg in "$@"; do
    printf '%s\n' "$arg" >> "$record"
done
# Only whether the variables are set; never their values.
signing_key=unset
[ -n "${PQVCS_SIGNING_KEY+x}" ] && signing_key=set
input_key=unset
[ -n "${INPUT_KEY+x}" ] && input_key=set
printf 'env PQVCS_SIGNING_KEY=%s INPUT_KEY=%s\n' "$signing_key" "$input_key" >> "$record"
printf '%s\n' '---' >> "$record"
if [ -t 0 ]; then
    : > "$record.stdin.$n"
else
    cat > "$record.stdin.$n"
fi
if [ -n "${STAND_IN_GH_FAIL-}" ] && [ "${1-} ${2-}" = "$STAND_IN_GH_FAIL" ]; then
    printf '%s\n' 'stand-in gh: failing as asked' >&2
    exit 1
fi
if [ "${1-}" = secret ] && [ "${2-}" = list ]; then
    for name in ${STAND_IN_GH_SECRETS-}; do
        printf '%s\n' "$name"
    done
elif [ "${1-}" = release ] && [ "${2-}" = view ]; then
    if [ -n "${STAND_IN_GH_NO_RELEASE+set}" ]; then
        exit 1
    fi
fi
exit 0
"#;

/// One recorded `gh` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhCall {
    /// The arguments, in order.
    pub args: Vec<String>,
    /// Whether `PQVCS_SIGNING_KEY` was set in `gh`'s environment.
    pub signing_key_set: bool,
    /// Whether `INPUT_KEY` was set in `gh`'s environment.
    pub input_key_set: bool,
    /// What `gh` read on standard input.
    pub stdin: Vec<u8>,
}

/// A Stand_In_Gh installed as `<dir>/stand-in-gh/bin/gh`.
#[cfg(unix)]
pub struct StandInGh {
    bin_dir: PathBuf,
    record: PathBuf,
}

#[cfg(unix)]
impl StandInGh {
    /// Writes the script under `dir` and makes it executable.
    ///
    /// The file is written by a child `sh`, never opened for writing in this
    /// process: a write descriptor here could be inherited by a process that
    /// another test thread is forking, and executing the script would then
    /// fail with "Text file busy" (ETXTBSY).
    pub fn install(dir: &Path) -> Self {
        use std::io::Write;
        use std::process::Stdio;
        let root = dir.join("stand-in-gh");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let gh = bin_dir.join("gh");
        let mut child = Command::new("/bin/sh")
            .args(["-c", r#"cat > "$1" && chmod 755 "$1""#, "sh"])
            .arg(&gh)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(STAND_IN_GH_SCRIPT.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
        Self {
            bin_dir,
            record: root.join("record"),
        }
    }

    /// The directory holding `gh`.
    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }

    /// The record file.
    pub fn record(&self) -> &Path {
        &self.record
    }

    /// Puts the Stand_In_Gh first on `cmd`'s `PATH` and points it at the record.
    pub fn apply(&self, cmd: &mut Command) {
        let mut paths = vec![self.bin_dir.clone()];
        if let Some(old) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&old));
        }
        cmd.env("PATH", std::env::join_paths(paths).unwrap())
            .env("STAND_IN_GH_RECORD", &self.record);
    }

    /// Every recorded call, in order. Empty if `gh` never ran.
    pub fn calls(&self) -> Vec<GhCall> {
        let Ok(text) = std::fs::read_to_string(&self.record) else {
            return Vec::new();
        };
        let mut calls = Vec::new();
        let mut lines: Vec<&str> = Vec::new();
        for line in text.lines() {
            if line != "---" {
                lines.push(line);
                continue;
            }
            let env: Vec<&str> = lines.pop().unwrap().split(' ').collect();
            assert_eq!(env.first(), Some(&"env"), "bad record entry");
            let n = calls.len() + 1;
            let stdin_path = PathBuf::from(format!("{}.stdin.{n}", self.record.display()));
            calls.push(GhCall {
                args: lines.drain(..).map(str::to_owned).collect(),
                signing_key_set: env.contains(&"PQVCS_SIGNING_KEY=set"),
                input_key_set: env.contains(&"INPUT_KEY=set"),
                stdin: std::fs::read(stdin_path).unwrap(),
            });
        }
        assert!(lines.is_empty(), "unterminated record entry: {lines:?}");
        calls
    }
}
