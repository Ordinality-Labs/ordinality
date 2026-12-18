//! Consolidated integration tests for `pqvcs-sign`.
//!
//! `smoke.rs` remains its own test binary so release builds can invoke
//! `cargo test --release -p pqvcs-sign --test smoke`.

#[path = "../common/mod.rs"]
mod common;

mod backend_cli_json_quiet;
mod backend_cli_keys;
mod backend_cli_output;
mod backend_cli_setup_ci;
mod backend_cli_sign;
mod backend_cli_verify;
mod backend_cli_version;
mod backend_prop_keystore;
mod format_doc;
mod prop_display;
mod scaffold;

// The Smoke_Test again, in an Interim_Build only (issue #20). `smoke.rs` stays
// its own binary for `--test smoke`, and the interim run selects only tests
// under a `backend_` module, so the default build still runs it once.
// `smoke.rs` declares its own `mod common;`, a second copy of the one above.
#[cfg(not(feature = "mldsa-context"))]
#[allow(clippy::duplicate_mod)]
#[path = "../smoke.rs"]
mod backend_smoke;
