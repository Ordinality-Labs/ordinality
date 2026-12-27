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
#[doc(hidden)]
pub mod output;
#[doc(hidden)]
pub mod base64;
#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
pub mod cloud_kms;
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
mod keys_durability;
pub(crate) mod oidc;
#[doc(hidden)]
pub mod oidc_jwks;
#[doc(hidden)]
pub mod oidc_pkce;
#[doc(hidden)]
pub mod oidc_pool;
#[doc(hidden)]
pub mod regular_file;
#[doc(hidden)]
pub mod rekor;
#[doc(hidden)]
pub mod revocation;
#[doc(hidden)]
pub mod rfc3161;
#[doc(hidden)]
pub mod setup_ci;
pub mod sign;
#[doc(hidden)]
pub mod sign_plan;
#[doc(hidden)]
pub mod sshsig;
pub mod tlog;
#[doc(hidden)]
pub mod verify;
pub(crate) mod verify_output;
pub(crate) mod version;

pub use error::ToolError;
#[doc(hidden)]
pub use oidc::binding_payload as oidc_binding_payload;
#[doc(hidden)]
pub use revocation::{
    signing_payload as revocation_signing_payload, EntryKind as RevocationEntryKind,
};

/// Runs the `pqvcs-sign` CLI binary using process arguments and returns its exit code.
pub fn run_binary() -> std::process::ExitCode {
    cli::run_binary()
}
