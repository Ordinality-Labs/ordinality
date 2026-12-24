//! `pqvcs-kernel`: the M1 trust kernel.
//!
//! Every hashed or signed format that later milestones write, plus the checks
//! that let anyone verify them offline. The library never touches the network.

// No panics on untrusted input (Requirement 14.2). Tests may unwrap and index.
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
// The only permitted unsafe code is the feature-gated aws-lc-sys FFI module,
// which opts in locally.
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod artifact;
pub mod atomic_rename;
pub mod chunk;
pub mod clock;
pub mod crypto;
pub mod encoding;
pub mod error;
pub mod git;
pub mod hash;
pub mod history;
mod history_workspace;
pub mod identity;
pub mod json;
pub mod log;
pub mod merkle;
pub mod object;
pub mod record;
pub mod regular_file;
pub mod root;
pub mod store;
#[cfg(test)]
pub(crate) mod test_helpers;
pub mod verify;

pub use error::{ArtifactError, DecodeError, DelegationError, KernelError, ProofError, SigError};

/// Computes the Castagnoli CRC-32C checksum of `data`.
///
/// This is a non-cryptographic integrity check (delegated to the workspace
/// `crc32c` crate) used for local framing and journal headers.
pub fn crc32c(data: &[u8]) -> u32 {
    ::crc32c::crc32c(data)
}
