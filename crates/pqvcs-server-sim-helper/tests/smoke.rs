//! Ensures workspace test builds and nextest archives compile and package the
//! `real_os_sim_helper` helper binary alongside other workspace test binaries.

use std::path::PathBuf;

#[test]
fn real_os_sim_helper_binary_is_built() {
    let binary = std::env::var_os("NEXTEST_BIN_EXE_real_os_sim_helper")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_real_os_sim_helper"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_real_os_sim_helper")));
    assert!(
        binary.is_file(),
        "real_os_sim_helper binary missing at {}",
        binary.display()
    );
}
