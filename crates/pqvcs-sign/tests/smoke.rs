//! The Smoke_Test (Requirements 11.3 to 11.5, 14.3 to 14.5, 14.8). Task 5.8.
//!
//! Drives a built `pqvcs-sign` end to end: the binary named by
//! `PQVCS_SIGN_BIN` (a release binary, from `scripts/onramp-release-build.sh`
//! or `scripts/windows-onramp-check.sh`), or else the one Cargo built for this
//! test run. Every run happens in a temporary directory with
//! `PQVCS_SIGNING_KEY`, `PQVCS_SIGN_KEY_DIR` and `CI` removed (runners set
//! `CI`, which would block laptop-key creation) and `LOCALAPPDATA`,
//! `XDG_DATA_HOME` and `HOME` pointed inside it, so the real user profile is
//! never touched.
//!
//! The fixtures in `tests/fixtures/` were each made once with a throwaway key:
//! `cross-platform.txt.pqsig` by a Default_Build (RFC 10073 algorithm ID) and
//! `cross-platform.txt.interim.pqsig` by an Interim_Build, with their Key_IDs
//! in the matching `.key-id` files.

mod common;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::TestDir;

/// The binary under test.
fn binary() -> PathBuf {
    match std::env::var_os("PQVCS_SIGN_BIN") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => std::env::var_os("NEXTEST_BIN_EXE_pqvcs-sign")
            .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-sign"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-sign"))),
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

/// An isolated environment in one temporary directory.
struct Env {
    dir: TestDir,
}

impl Env {
    fn new(name: &str) -> Self {
        let dir = TestDir::new(&format!("smoke-{name}"));
        for sub in ["home", "xdg-data", "localappdata"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn run<I, S>(&self, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        Command::new(binary())
            .args(args)
            .current_dir(self.path())
            .env_remove("ORD_SIGNING_KEY")
            .env_remove("ORD_SIGN_KEY_DIR")
            .env_remove("PQVCS_SIGNING_KEY")
            .env_remove("PQVCS_SIGN_KEY_DIR")
            .env_remove("CI")
            .env("HOME", self.path().join("home"))
            .env("XDG_DATA_HOME", self.path().join("xdg-data"))
            .env("LOCALAPPDATA", self.path().join("localappdata"))
            .output()
            .unwrap()
    }

    /// The default Key_Store: `%LOCALAPPDATA%\pqvcs-sign` on Windows,
    /// `$XDG_DATA_HOME/pqvcs-sign` elsewhere (Requirement 14.5).
    fn default_key_file(&self) -> PathBuf {
        let base = if cfg!(windows) {
            "localappdata"
        } else {
            "xdg-data"
        };
        self.path()
            .join(base)
            .join("pqvcs-sign")
            .join("signing-key")
    }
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

/// The Key_ID in a `Created CI signing key <Key_ID> (...)` or `key <Key_ID>` line.
fn key_id_in(output: &str) -> String {
    output
        .lines()
        .find_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            match words.as_slice() {
                ["Created", "CI", "signing", "key", id, ..] | ["Key_ID:", id] => {
                    Some((*id).to_owned())
                }
                _ => None,
            }
        })
        .unwrap_or_else(|| panic!("no Key_ID in:\n{output}"))
}

fn fixture_key_id(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name))
        .unwrap()
        .trim()
        .to_owned()
}

/// Whether the binary under test is a Default_Build, from its own `--version`.
fn binary_is_default_build() -> bool {
    let env = Env::new("build-kind");
    ok(&env.run(["--version"])).contains("(default build;")
}

#[test]
fn version_reports_a_default_build() {
    if !cfg!(feature = "mldsa-context") {
        eprintln!("skipped: this test run is an Interim_Build (--no-default-features)");
        return;
    }
    let env = Env::new("version");
    let line = ok(&env.run(["--version"]));
    assert!(line.starts_with("pqvcs-sign "), "{line}");
    assert!(
        line.contains("(default build; signs with id-MLDSA87-ECDSA-P384-SHA512)"),
        "{line}"
    );
}

#[test]
fn keygen_sign_and_verify_end_to_end() {
    let env = Env::new("end-to-end");
    let key = env.path().join("ci-key");
    let id = key_id_in(&ok(&env.run([
        OsStr::new("keygen"),
        OsStr::new("--out"),
        key.as_os_str(),
    ])));

    std::fs::write(env.path().join("release.tar.gz"), b"release bytes\n").unwrap();
    let signed = ok(&env.run([
        OsStr::new("sign"),
        OsStr::new("--key-file"),
        key.as_os_str(),
        OsStr::new("--tag"),
        OsStr::new("v1.0"),
        OsStr::new("release.tar.gz"),
    ]));
    assert!(signed.contains(&format!("  key {id}")), "{signed}");
    assert!(env.path().join("release.tar.gz.pqsig").is_file());

    let verified = ok(&env.run(["verify", "release.tar.gz", "--key", &id, "--tag", "v1.0"]));
    assert!(
        verified.starts_with("verified release.tar.gz\n"),
        "{verified}"
    );

    // An unpinned Key_ID.
    let other = env.path().join("other-key");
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
    std::fs::write(env.path().join("release.tar.gz"), b"release bytez\n").unwrap();
    fails(
        &env.run(["verify", "release.tar.gz", "--key", &id]),
        "digest mismatch",
    );

    // A missing signature file.
    std::fs::remove_file(env.path().join("release.tar.gz.pqsig")).unwrap();
    fails(
        &env.run(["verify", "release.tar.gz", "--key", &id]),
        "pqvcs-sign: verification failed:",
    );
}

#[test]
fn the_laptop_key_is_created_in_the_default_location_and_found_again() {
    let env = Env::new("laptop-key");
    let first = env.run(["key"]);
    let id = key_id_in(&ok(&first));
    assert!(text(&first.stderr).contains("Created a laptop signing key"));
    assert!(env.default_key_file().is_file());

    std::fs::write(env.path().join("notes.txt"), b"notes").unwrap();
    let signed = ok(&env.run(["sign", "notes.txt"]));
    assert!(signed.contains(&format!("  key {id}")), "{signed}");
    let second = env.run(["key"]);
    assert_eq!(key_id_in(&ok(&second)), id);
    assert!(!text(&second.stderr).contains("Created"));
    ok(&env.run(["verify", "notes.txt", "--key", &id]));
}

#[test]
fn the_interim_fixture_verifies_in_every_build() {
    let env = Env::new("fixture-interim");
    let artifact = fixtures().join("cross-platform.txt");
    let sig = fixtures().join("cross-platform.txt.interim.pqsig");
    let id = fixture_key_id("cross-platform.txt.interim.key-id");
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

#[test]
fn the_rfc_fixture_verifies_only_in_a_default_build() {
    let env = Env::new("fixture-rfc");
    let artifact = fixtures().join("cross-platform.txt");
    let id = fixture_key_id("cross-platform.txt.key-id");
    let out = env.run([
        OsStr::new("verify"),
        artifact.as_os_str(),
        OsStr::new("--key"),
        OsStr::new(&id),
    ]);
    if binary_is_default_build() {
        assert!(ok(&out).contains("id-MLDSA87-ECDSA-P384-SHA512"));
    } else {
        fails(&out, "unsupported in this build");
        assert!(!text(&out.stderr).contains("bad signature"));
    }
}

#[test]
fn a_changed_fixture_is_rejected() {
    let env = Env::new("fixture-changed");
    let copy = env.path().join("cross-platform.txt");
    let mut bytes = std::fs::read(fixtures().join("cross-platform.txt")).unwrap();
    bytes[0] ^= 0x20;
    std::fs::write(&copy, &bytes).unwrap();
    let sig = fixtures().join("cross-platform.txt.interim.pqsig");
    let id = fixture_key_id("cross-platform.txt.interim.key-id");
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
