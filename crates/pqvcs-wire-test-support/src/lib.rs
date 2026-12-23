//! `pqvcs-wire-test-support`: dev-only independent byte encoders for
//! `pqvcs-wire` and `pqvcs-server-core` tests.
//!
//! This crate shares no code with the production readers or writers in
//! `pqvcs-wire`, and is never a normal or build dependency of any workspace
//! crate.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-wire-test-support is dev-only and must never be compiled into a release build"
);

pub mod rec_codec;
pub mod wire;
