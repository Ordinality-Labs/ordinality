//! `pqvcs-dev-feature-unify`: dev-only feature unification anchor for interim
//! `--no-default-features` check and test passes.
//!
//! Under Cargo resolver v2, host dependencies (proc-macros and build scripts)
//! unify features separately from target dependencies. Referencing this crate
//! strictly under `[dev-dependencies]` unifies host `syn/visit-mut` with
//! `--workspace` builds without altering any crate's normal or build
//! dependency graph.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-dev-feature-unify is dev-only and must never be compiled into a release build"
);
