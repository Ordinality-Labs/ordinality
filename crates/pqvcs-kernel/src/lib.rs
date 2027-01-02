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
mod crc32c;
#[cfg(test)]
mod crc32c_tests;
pub mod crypto;
pub mod encoding;
pub mod error;
pub mod git;
mod git_promisor;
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
pub mod sync_policy;
pub mod tag;
pub mod verify;

pub use error::{ArtifactError, DecodeError, DelegationError, KernelError, ProofError, SigError};

/// Computes the Castagnoli CRC-32C checksum of `data`.
///
/// This is a non-cryptographic integrity check used for local framing and
/// journal headers. On `x86_64` CPUs with `sse4.2` and `pclmulqdq`, it uses
/// an SSE4.2/PCLMULQDQ fusion kernel; on all other targets it delegates to
/// the workspace `crc32c` crate.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c::crc32c_append(0, data)
}

/// Appends `data` to an existing Castagnoli CRC-32C checksum `crc`.
///
/// Produces bit-exact output matching `::crc32c::crc32c_append` while sharing
/// the accelerated `x86_64` SSE4.2/PCLMULQDQ fusion kernel when available.
#[inline]
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    crc32c::crc32c_append(crc, data)
}
