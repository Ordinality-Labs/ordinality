//! `pqvcs-sign-test-support`: dev-only shared test helpers and smoke assertions
//! for `pqvcs-sign` integration tests.
//!
//! This crate is never a normal or build dependency of any workspace crate.

#![forbid(unsafe_code)]
#![allow(
    dead_code,
    missing_docs,
    missing_debug_implementations,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-sign-test-support is dev-only and must never be compiled into a release build"
);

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

/// Runs `pqvcs-sign` in an isolated environment inside one [`TestDir`]:
///
/// - `PQVCS_SIGNING_KEY`, `PQVCS_SIGN_KEY_DIR` and `CI` removed, so the
///   caller's key and CI runners' `CI=true` never leak in;
/// - `HOME`, `XDG_DATA_HOME` and `LOCALAPPDATA` set to directories inside it,
///   so a laptop key is only ever created there;
/// - the working directory set to it.
pub struct Tool {
    dir: TestDir,
    binary: PathBuf,
}

impl Tool {
    /// A fresh isolated environment targeting `binary`.
    pub fn with_binary(name: &str, binary: PathBuf) -> Self {
        let dir = TestDir::new(name);
        for sub in ["home", "xdg-data", "localappdata"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir, binary }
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
        let mut cmd = Command::new(&self.binary);
        cmd.args(args)
            .current_dir(self.dir())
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

/// Shared end-to-end smoke assertions used by both `tests/smoke.rs` and the
/// interim-build `backend_smoke` module in `tests/integration/main.rs`.
pub mod smoke {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::process::Output;

    use super::Tool;

    fn default_key_file(env: &Tool) -> PathBuf {
        let base = if cfg!(windows) {
            "localappdata"
        } else {
            "xdg-data"
        };
        env.dir().join(base).join("pqvcs-sign").join("signing-key")
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn ok(out: &Output) -> String {
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        text(&out.stdout)
    }

    fn fails(out: &Output, reason: &str) {
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
        let err = text(&out.stderr);
        assert!(err.contains(reason), "expected {reason:?} in: {err}");
    }

    fn key_id_in(output: &str) -> String {
        output
            .lines()
            .find_map(|l| {
                let words: Vec<&str> = l.split_whitespace().collect();
                match words.as_slice() {
                    ["Created", "CI", "signing", "key", id, ..] | ["key", id] => {
                        Some((*id).to_owned())
                    }
                    _ => None,
                }
            })
            .unwrap_or_else(|| panic!("no Key_ID in:\n{output}"))
    }

    fn fixture_key_id(fixtures_dir: &Path, name: &str) -> String {
        std::fs::read_to_string(fixtures_dir.join(name))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn binary_is_default_build(binary: &Path) -> bool {
        let env = Tool::with_binary("smoke-build-kind", binary.to_path_buf());
        ok(&env.run(["--version"])).contains("(default build;")
    }

    pub fn version_reports_a_default_build(binary: PathBuf) {
        let env = Tool::with_binary("smoke-version", binary);
        let line = ok(&env.run(["--version"]));
        assert!(line.starts_with("pqvcs-sign "), "{line}");
        assert!(
            line.contains(
                "(default build; signs with id-MLDSA87-ECDSA-P384-SHA512; https-transport "
            ),
            "{line}"
        );
        assert!(
            line.contains("https-transport enabled)") || line.contains("https-transport disabled)"),
            "{line}"
        );
    }

    pub fn keygen_sign_and_verify_end_to_end(binary: PathBuf) {
        let env = Tool::with_binary("smoke-end-to-end", binary);
        let key = env.dir().join("ci-key");
        let id = key_id_in(&ok(&env.run([
            OsStr::new("keygen"),
            OsStr::new("--out"),
            key.as_os_str(),
        ])));

        std::fs::write(env.dir().join("release.tar.gz"), b"release bytes\n").unwrap();
        let signed = ok(&env.run([
            OsStr::new("sign"),
            OsStr::new("--key-file"),
            key.as_os_str(),
            OsStr::new("--tag"),
            OsStr::new("v1.0"),
            OsStr::new("release.tar.gz"),
        ]));
        assert!(signed.contains(&format!("  key {id}")), "{signed}");
        assert!(env.dir().join("release.tar.gz.pqsig").is_file());

        let verified = ok(&env.run(["verify", "release.tar.gz", "--key", &id, "--tag", "v1.0"]));
        assert!(
            verified.starts_with("verified release.tar.gz\n"),
            "{verified}"
        );

        // An unpinned Key_ID.
        let other = env.dir().join("other-key");
        let other_id = key_id_in(&ok(&env.run([
            OsStr::new("keygen"),
            OsStr::new("--profile"),
            OsStr::new("strict"),
            OsStr::new("--out"),
            other.as_os_str(),
        ])));
        fails(
            &env.run(["verify", "release.tar.gz", "--key", &other_id]),
            "key not pinned",
        );

        // A changed file.
        std::fs::write(env.dir().join("release.tar.gz"), b"release bytez\n").unwrap();
        fails(
            &env.run(["verify", "release.tar.gz", "--key", &id]),
            "digest mismatch",
        );

        // A missing signature file.
        std::fs::remove_file(env.dir().join("release.tar.gz.pqsig")).unwrap();
        fails(
            &env.run(["verify", "release.tar.gz", "--key", &id]),
            "NOT VERIFIED",
        );
    }

    pub fn the_laptop_key_is_created_in_the_default_location_and_found_again(binary: PathBuf) {
        let env = Tool::with_binary("smoke-laptop-key", binary);
        let first = env.run(["key"]);
        let id = key_id_in(&ok(&first));
        assert!(text(&first.stderr).contains("Created a laptop signing key"));
        assert!(default_key_file(&env).is_file());

        std::fs::write(env.dir().join("notes.txt"), b"notes").unwrap();
        let signed = ok(&env.run(["sign", "notes.txt"]));
        assert!(signed.contains(&format!("  key {id}")), "{signed}");
        let second = env.run(["key"]);
        assert_eq!(key_id_in(&ok(&second)), id);
        assert!(!text(&second.stderr).contains("Created"));
        ok(&env.run(["verify", "notes.txt", "--key", &id]));
    }

    // Note: `tests/fixtures/cross-platform.txt` retains its original text verbatim because
    // it is verified against the committed `.pqsig` and `.interim.pqsig` signatures; it
    // stays exempt from legacy-naming cleanup until a planned fixture rotation.
    pub fn the_interim_fixture_verifies_in_every_build(binary: PathBuf, fixtures_dir: &Path) {
        let env = Tool::with_binary("smoke-fixture-interim", binary);
        let artifact = fixtures_dir.join("cross-platform.txt");
        let sig = fixtures_dir.join("cross-platform.txt.interim.pqsig");
        let id = fixture_key_id(fixtures_dir, "cross-platform.txt.interim.key-id");
        let out = ok(&env.run([
            OsStr::new("verify"),
            artifact.as_os_str(),
            OsStr::new("--sig"),
            sig.as_os_str(),
            OsStr::new("--key"),
            OsStr::new(&id),
        ]));
        assert!(
            out.contains("pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"),
            "{out}"
        );
    }

    pub fn the_rfc_fixture_verifies_only_in_a_default_build(binary: PathBuf, fixtures_dir: &Path) {
        let env = Tool::with_binary("smoke-fixture-rfc", binary);
        let artifact = fixtures_dir.join("cross-platform.txt");
        let id = fixture_key_id(fixtures_dir, "cross-platform.txt.key-id");
        let out = env.run([
            OsStr::new("verify"),
            artifact.as_os_str(),
            OsStr::new("--key"),
            OsStr::new(&id),
        ]);
        if binary_is_default_build(&env.binary) {
            assert!(ok(&out).contains("id-MLDSA87-ECDSA-P384-SHA512"));
        } else {
            fails(&out, "unsupported in this build");
            assert!(!text(&out.stderr).contains("bad signature"));
        }
    }

    pub fn a_changed_fixture_is_rejected(binary: PathBuf, fixtures_dir: &Path) {
        let env = Tool::with_binary("smoke-fixture-changed", binary);
        let copy = env.dir().join("cross-platform.txt");
        let mut bytes = std::fs::read(fixtures_dir.join("cross-platform.txt")).unwrap();
        bytes[0] ^= 0x20;
        std::fs::write(&copy, &bytes).unwrap();
        let sig = fixtures_dir.join("cross-platform.txt.interim.pqsig");
        let id = fixture_key_id(fixtures_dir, "cross-platform.txt.interim.key-id");
        fails(
            &env.run([
                OsStr::new("verify"),
                copy.as_os_str(),
                OsStr::new("--sig"),
                sig.as_os_str(),
                OsStr::new("--key"),
                OsStr::new(&id),
            ]),
            "digest mismatch",
        );
    }
}
