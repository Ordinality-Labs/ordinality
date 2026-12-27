//! Consolidated unit tests for `pqvcs-sign`.

mod base64;
mod cli;
mod cli_fast_path;
mod cloud_kms;
mod display;
mod error;
mod git_signer;
mod https;
mod json;
#[cfg(unix)]
mod keys;
#[cfg(feature = "https-transport")]
mod oidc_jwks;
mod oidc_pkce;
mod oidc_pool;
mod output;
mod rekor;
mod revocation;
mod rfc3161;
mod sign_backend;
mod sign_plan;
mod sshsig;
mod tlog;
mod verify;
mod verify_cache;
