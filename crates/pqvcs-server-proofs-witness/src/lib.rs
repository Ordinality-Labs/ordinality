//! `pqvcs-server-proofs-witness`: Sans-I/O server publication pairs, witness quorum, hosted witness and intake reconciliation.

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

pub mod hosted_witness;
pub mod publication_pair;
pub mod witness_intake_reconciliation;
pub mod witness_quorum;
pub mod witness_quorum_v2;
