//! Ensures workspace test builds and nextest archives compile and package the
//! `race_git`, `fake_git`, and `probe_git` helper binaries alongside other
//! workspace test binaries.

use std::path::PathBuf;

#[test]
fn race_git_binary_is_built() {
    let binary = std::env::var_os("NEXTEST_BIN_EXE_race_git")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_race_git"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_race_git")));
    assert!(
        binary.is_file(),
        "race_git binary missing at {}",
        binary.display()
    );
}

#[test]
fn fake_git_binary_is_built() {
    let binary = std::env::var_os("NEXTEST_BIN_EXE_fake_git")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_fake_git"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fake_git")));
    assert!(
        binary.is_file(),
        "fake_git binary missing at {}",
        binary.display()
    );
}

#[test]
fn probe_git_binary_is_built() {
    let binary = std::env::var_os("NEXTEST_BIN_EXE_probe_git")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_probe_git"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_probe_git")));
    assert!(
        binary.is_file(),
        "probe_git binary missing at {}",
        binary.display()
    );
}
