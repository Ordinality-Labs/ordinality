//! Consolidated unit tests for `pqvcs-sign`.

mod base64;
mod cli;
mod display;
mod error;
mod git_signer;
mod https;
mod json;
#[cfg(unix)]
mod keys;
#[cfg(feature = "https-transport")]
mod oidc_jwks;
mod oidc_pool;
mod output;
mod revocation;
mod rfc3161;
mod sign_backend;
mod sign_plan;
mod tlog;
mod verify;
