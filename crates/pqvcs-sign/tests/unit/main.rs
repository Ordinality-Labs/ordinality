//! Consolidated unit tests for `pqvcs-sign`.

mod base64;
mod cli;
mod display;
mod error;
mod git_signer;
mod https;
mod json;
mod json_parse;
#[cfg(unix)]
mod keys;
#[cfg(feature = "https-transport")]
mod oidc_jwks;
mod revocation;
mod rfc3161;
mod sign_backend;
mod sign_plan;
mod tlog;
mod verify;
