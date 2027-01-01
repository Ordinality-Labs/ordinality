//! `pqvcs-wire-proofs`: sans-I/O portable proof-carrying change, protected
//! proof, offline bundle, and witness intake reconciliation codecs and
//! verifiers shared between client (`pqvcs-cli`) and proof-consuming server
//! crates.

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
#![warn(missing_docs, missing_debug_implementations)]

pub mod change_proof;
mod change_proof_decode;
mod change_proof_verify;
mod change_proof_verify_multi;
pub mod offline_bundle;
pub mod proof_composition;
pub mod protected_proof;
mod protected_proof_display;
pub mod witness_intake_reconciliation;
