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
pub(crate) mod base64;
pub(crate) mod bundle;
pub(crate) mod cli;
pub(crate) mod cloud_kms;
pub mod display;
pub(crate) mod dsse;
pub(crate) mod error;
pub(crate) mod git_signer;
pub(crate) mod https;
pub(crate) mod https_kms;
pub(crate) mod json;
pub mod keys;
pub(crate) mod oidc;
pub(crate) mod oidc_jwks;
pub(crate) mod oidc_pkce;
pub(crate) mod oidc_pool;
mod regular_file;
pub(crate) mod rekor;
pub(crate) mod revocation;
pub(crate) mod rfc3161;
pub(crate) mod setup_ci;
pub mod sign;
pub(crate) mod sign_plan;
pub(crate) mod sshsig;
pub(crate) mod style;
pub mod tlog;
pub(crate) mod verify;
pub(crate) mod verify_output;
pub(crate) mod version;

pub use error::ToolError;
#[doc(hidden)]
pub use oidc::binding_payload as oidc_binding_payload;
#[doc(hidden)]
pub use rekor::{
    convert_rekor_response_to_proof, derive_rekor_key_id, rekor_key_id_input, rekor_set_payload,
    rekor_spki_der, rfc6962_leaf_hash as rekor_leaf_hash,
};
#[doc(hidden)]
pub use revocation::{
    signing_payload as revocation_signing_payload, EntryKind as RevocationEntryKind,
};

/// Builds the full `clap::Command` tree for `pqvcs-sign` so workspace
/// packaging tools can generate shell completions and manual pages without
/// linking `clap_complete` or `clap_mangen` into `pqvcs-sign`.
pub fn cli_command() -> clap::Command {
    pqvcs_sign_cli_schema::build_cli_command()
}

/// Runs the `pqvcs-sign` CLI binary using process arguments and returns its exit code.
pub fn run_binary() -> std::process::ExitCode {
    cli::run_binary()
}
