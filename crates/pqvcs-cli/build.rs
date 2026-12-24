//! Build script for `pqvcs-cli` (`ord`).
//!
//! On Windows MSVC targets, delay-load `advapi32.dll` for the `ord` binary so
//! commands that never call the Windows ownership helpers in
//! `pqvcs_cli_core::windows_owner` do not eagerly load `ADVAPI32.dll` at
//! process startup.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        println!("cargo:rustc-link-arg-bin=ord=/DELAYLOAD:advapi32.dll");
        println!("cargo:rustc-link-arg-bin=ord=delayimp.lib");
    }
}
