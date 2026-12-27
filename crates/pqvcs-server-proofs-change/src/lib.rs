//! `pqvcs-server-proofs-change`: Sans-I/O server change proofs, durable acceptance and offline bundles.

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

pub mod change_proof;
#[cfg_attr(not(test), allow(dead_code))]
pub mod durable_acceptance;
pub mod offline_bundle;
