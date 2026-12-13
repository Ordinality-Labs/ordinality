//! Records the compiler and library versions the harness was built with, for
//! `environment.json` (Requirement 15.7). The library versions come from the
//! workspace `Cargo.lock`, which pins exactly what was compiled.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![forbid(unsafe_code)]
use std::path::PathBuf;
use std::process::Command;

/// The `version` of the `[[package]]` named `name` in `lock`, or "unknown".
fn locked_version(lock: &str, name: &str) -> String {
    let wanted = format!("name = \"{name}\"");
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line.trim() == wanted {
            if let Some(v) = lines
                .next()
                .and_then(|l| l.trim().strip_prefix("version = \""))
                .and_then(|l| l.strip_suffix('"'))
            {
                return v.to_string();
            }
        }
    }
    "unknown".to_string()
}

fn main() {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let rustc_version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map_or_else(|| "unknown".to_string(), |s| s.trim().to_string());
    println!("cargo:rustc-env=PQVCS_RUSTC_VERSION={rustc_version}");

    let lock_path = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .map(|d| d.join("..").join("..").join("Cargo.lock"));
    let lock = lock_path
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    for (var, name) in [
        ("PQVCS_AWS_LC_RS_VERSION", "aws-lc-rs"),
        ("PQVCS_AWS_LC_SYS_VERSION", "aws-lc-sys"),
    ] {
        println!("cargo:rustc-env={var}={}", locked_version(&lock, name));
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
}
