//! Cached Git executable resolution and version detection for integration tests.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

static RESOLVED_GIT: LazyLock<PathBuf> = LazyLock::new(|| {
    let path =
        pqvcs_cli_git::git::binary::find_on_path().expect("Git executable not found on PATH");
    if path.is_absolute() {
        path
    } else {
        std::path::absolute(&path).unwrap_or(path)
    }
});

static GIT_VERSION: LazyLock<(String, (u32, u32))> = LazyLock::new(|| {
    let version = Command::new(git_executable())
        .arg("version")
        .env("LC_ALL", "C")
        .output()
        .expect("run Git version check");
    assert!(version.status.success(), "{version:?}");
    let text = String::from_utf8_lossy(&version.stdout).trim().to_owned();
    let mut parts = text
        .strip_prefix("git version ")
        .expect("Git version prefix")
        .split('.');
    let major: u32 = parts.next().expect("Git major version").parse().unwrap();
    let minor: u32 = parts.next().expect("Git minor version").parse().unwrap();
    assert!((major, minor) >= (2, 34), "Git 2.34 required: {text}");
    (text, (major, minor))
});

/// Resolves the system Git executable on `PATH` once per test binary, reusing
/// `pqvcs_cli_git::git::binary::find_on_path` so Windows unwraps `Git\cmd\git.exe`.
pub fn git_executable() -> &'static Path {
    RESOLVED_GIT.as_path()
}

/// Returns the cached trimmed `git version` output after verifying Git >= 2.34.
pub(crate) fn git_version_text() -> &'static str {
    GIT_VERSION.0.as_str()
}

/// Returns the cached `(major, minor)` Git version after verifying Git >= 2.34.
pub fn git_version() -> (u32, u32) {
    GIT_VERSION.1
}

/// Verifies once per test binary that the resolved Git executable is at least
/// version 2.34.
pub fn verify_git_version() {
    let _ = git_version_text();
}
