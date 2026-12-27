//! `pqvcs-sign`: the signing on-ramp's command-line tool.
//!
//! One public function per command, so tests can call them; `main.rs` parses
//! the arguments with `clap` and maps results to exit codes. Every hash, key
//! and signature operation goes through `pqvcs-kernel` (Requirement 1.1).

// No panics on input data (Requirements 1.5, 16.2). Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[macro_use]
pub(crate) mod output;
#[doc(hidden)]
pub mod base64;
#[doc(hidden)]
pub mod cli;
pub mod display;
#[doc(hidden)]
pub mod error;
#[doc(hidden)]
pub mod git_signer;
#[doc(hidden)]
pub mod https;
pub(crate) mod https_kms;
#[doc(hidden)]
pub mod json;
pub mod keys;
pub(crate) mod oidc;
pub(crate) mod oidc_jwks;
#[doc(hidden)]
pub use self::oidc::{parse_jwt_compact, OfflineJwks, ParsedJwt};
mod regular_file;
#[doc(hidden)]
pub mod revocation;
#[doc(hidden)]
pub mod rfc3161;
pub(crate) mod setup_ci;
pub mod sign;
#[doc(hidden)]
pub mod sign_plan;
pub mod tlog;
#[doc(hidden)]
pub mod verify;
pub(crate) mod verify_output;
pub(crate) mod version;

pub use error::ToolError;

/// Runs the `pqvcs-sign` CLI binary using process arguments and returns its exit code.
pub fn run_binary() -> std::process::ExitCode {
    cli::run_binary()
}

#[doc(hidden)]
pub use oidc_jwks::JwksResolver;
#[doc(hidden)]
pub use output::{BatchOut, OutputMode};
#[doc(hidden)]
pub use regular_file::open_regular_file;
#[doc(hidden)]
pub use setup_ci::SetupCiArgs;
