//! The Smoke_Test in an Interim_Build (`--no-default-features`, issue #20).
//!
//! `smoke.rs` stays its own binary for `--test smoke`, and the interim run
//! selects only tests under a `backend_` module, so the default build still
//! runs it once.

use std::path::{Path, PathBuf};

use pqvcs_sign_test_support::smoke;

fn binary() -> PathBuf {
    match std::env::var_os("PQVCS_SIGN_BIN") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => crate::common::binary(),
    }
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

#[test]
fn version_reports_a_default_build() {
    if !cfg!(feature = "mldsa-context") {
        eprintln!("skipped: this test run is an Interim_Build (--no-default-features)");
        return;
    }
    smoke::version_reports_a_default_build(binary());
}

#[test]
fn keygen_sign_and_verify_end_to_end() {
    smoke::keygen_sign_and_verify_end_to_end(binary());
}

#[test]
fn the_laptop_key_is_created_in_the_default_location_and_found_again() {
    smoke::the_laptop_key_is_created_in_the_default_location_and_found_again(binary());
}

#[test]
fn the_interim_fixture_verifies_in_every_build() {
    smoke::the_interim_fixture_verifies_in_every_build(binary(), &fixtures_dir());
}

#[test]
fn the_rfc_fixture_verifies_only_in_a_default_build() {
    smoke::the_rfc_fixture_verifies_only_in_a_default_build(binary(), &fixtures_dir());
}

#[test]
fn a_changed_fixture_is_rejected() {
    smoke::a_changed_fixture_is_rejected(binary(), &fixtures_dir());
}
