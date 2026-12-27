//! `pqvcs-server-proofs-aux`: Sans-I/O server auxiliary proof harnesses, proof serving, merkle projection, marker verifier and checkpoints.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations, unreachable_pub)]

pub mod bounded_proof_harness;
pub mod marker_verifier;
pub mod merkle_projection;
pub mod proof_checkpoints;
pub mod proof_serving;
pub mod regional_status_proof;
