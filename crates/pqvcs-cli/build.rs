//! Build script for `pqvcs-cli` (`ord`).
//!
//! On Windows MSVC targets, delay-load `advapi32.dll` (and `ws2_32.dll` when
//! `hosted-client` is enabled) for the `ord` binary so local commands that
//! never call Windows ownership helpers or TCP networking do not eagerly load
//! `ADVAPI32.dll` or `WS2_32.dll` at process startup.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        println!("cargo::rustc-link-arg-bin=ord=/DELAYLOAD:advapi32.dll");
        if std::env::var_os("CARGO_FEATURE_HOSTED_CLIENT").is_some() {
            println!("cargo::rustc-link-arg-bin=ord=/DELAYLOAD:ws2_32.dll");
        }
        println!("cargo::rustc-link-arg-bin=ord=delayimp.lib");
    }
}
