//! `pqvcs-cli-test-support`: dev-only shared integration test helpers and
//! reference models for `pqvcs-cli`.
//!
//! This crate is never a normal or build dependency of any workspace crate.

#![forbid(unsafe_code)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-cli-test-support is dev-only and must never be compiled into a release build"
);

pub mod common;
pub mod reference;
