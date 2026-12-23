//! The Smoke_Test (Requirements 11.3 to 11.5, 14.3 to 14.5, 14.8). Task 5.8.
//!
//! Drives a built `pqvcs-sign` end to end: the binary named by
//! `PQVCS_SIGN_BIN`, or else the one Cargo built for this test run.

use std::path::PathBuf;

use pqvcs_sign::test_utils::smoke;

fn binary() -> PathBuf {
    match std::env::var_os("PQVCS_SIGN_BIN") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => std::env::var_os("NEXTEST_BIN_EXE_pqvcs-sign")
            .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-sign"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-sign"))),
    }
}

#[test]
fn version_reports_a_default_build() {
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
    smoke::the_interim_fixture_verifies_in_every_build(binary());
}

#[test]
fn the_rfc_fixture_verifies_only_in_a_default_build() {
    smoke::the_rfc_fixture_verifies_only_in_a_default_build(binary());
}

#[test]
fn a_changed_fixture_is_rejected() {
    smoke::a_changed_fixture_is_rejected(binary());
}
