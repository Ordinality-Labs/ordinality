//! Cross-crate locator for the `real_os_sim_helper` binary built by
//! `pqvcs-server-sim-helper`.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("pqvcs-server-sim lives under <workspace>/crates/")
        .to_path_buf()
}

fn target_profile_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("locate current test executable");
    if exe.parent().and_then(Path::file_name) == Some(OsStr::new("deps"))
        && let Some(profile_dir) = exe.parent().and_then(Path::parent)
    {
        return profile_dir.to_path_buf();
    }
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.file_name() == Some(OsStr::new("debug")) {
            return ancestor.to_path_buf();
        }
    }
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(target_dir).join("debug");
    }
    workspace_root().join("target").join("debug")
}

/// Locates `real_os_sim_helper` via nextest/Cargo env overrides, an already-built
/// binary in the active target profile directory (for example, extracted from a
/// nextest archive), or builds it on demand from `pqvcs-server-sim-helper` once
/// per test process under a cross-process file lock.
pub(crate) fn real_os_sim_helper_binary() -> PathBuf {
    static HELPER_BIN: OnceLock<PathBuf> = OnceLock::new();

    if let Some(path) = std::env::var_os("NEXTEST_BIN_EXE_real_os_sim_helper")
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var_os("CARGO_BIN_EXE_real_os_sim_helper").filter(|value| !value.is_empty())
        })
    {
        return PathBuf::from(path);
    }

    HELPER_BIN
        .get_or_init(|| {
            let profile_dir = target_profile_dir();
            let filename = if cfg!(windows) {
                "real_os_sim_helper.exe"
            } else {
                "real_os_sim_helper"
            };
            let binary = profile_dir.join(filename);
            if binary.is_file() {
                return binary;
            }

            let tmp_dir = profile_dir.parent().unwrap_or(&profile_dir).join("tmp");
            fs::create_dir_all(&tmp_dir).unwrap_or_else(|error| {
                panic!(
                    "failed to create build lock dir {}: {error}",
                    tmp_dir.display()
                )
            });
            let lock_path = tmp_dir.join("real-os-sim-helper-build.lock");
            let lock_file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)
                .unwrap_or_else(|error| {
                    panic!(
                        "failed to open real_os_sim_helper build lock {}: {error}",
                        lock_path.display()
                    )
                });
            lock_file.lock().unwrap_or_else(|error| {
                panic!(
                    "failed to acquire real_os_sim_helper build lock {}: {error}",
                    lock_path.display()
                )
            });

            if !binary.is_file() {
                let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
                let status = Command::new(cargo)
                    .args([
                        "build",
                        "--locked",
                        "-p",
                        "pqvcs-server-sim-helper",
                        "--bin",
                        "real_os_sim_helper",
                    ])
                    .current_dir(workspace_root())
                    .status()
                    .expect("spawn cargo build for real_os_sim_helper");
                let _ = lock_file.unlock();
                assert!(
                    status.success(),
                    "cargo build --locked -p pqvcs-server-sim-helper --bin real_os_sim_helper failed"
                );
            } else {
                let _ = lock_file.unlock();
            }

            assert!(
                binary.is_file(),
                "real_os_sim_helper binary is missing at {}",
                binary.display()
            );
            binary
        })
        .clone()
}
