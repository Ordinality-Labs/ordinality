//! `pqvcs-server-ops-core`: Sans-I/O server core operations imported by proofs: CAS, envelopes, merge, legal holds, redaction and strict witness.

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

pub mod bound_time;
pub mod cas;
pub mod dag_bases;
pub mod envelope_v2;
pub mod group_boundary;
pub mod hold_approval;
pub mod land_receipt;
pub mod legal_hold;
pub mod legal_hold_order;
pub mod locator;
pub mod merge;
pub mod merge_conflict;
mod merge_text;
#[doc(hidden)]
pub mod path;
pub mod policy_receipt;
pub mod redacted;
pub mod redaction;
pub mod release_manifest;
pub mod review_verdict;
pub mod strict_witness;
