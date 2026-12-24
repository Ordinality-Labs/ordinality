//! `pqvcs-server-proofs`: Sans-I/O server proof composition, change proofs, offline bundles, merkle projection and witness quorum.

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

pub mod bootstrap_validator;
pub mod bounded_proof_harness;
pub mod change_proof;
pub mod cold_trust;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod durable_acceptance;
pub mod external_pin;
pub mod floor_custody;
pub mod genesis_container;
pub mod hosted_witness;
pub mod intake_fence;
pub mod issuance_seal;
#[cfg(test)]
mod m8_wire;
pub mod manifest_subject_replay;
pub mod marker_verifier;
pub mod merkle_projection;
pub mod native_role_paths;
pub mod note_time;
pub mod object_role_closure;
pub mod offline_bundle;
pub mod projected_carrier;
pub mod proof_checkpoints;
pub mod proof_composition;
pub mod proof_preimage;
pub mod proof_serving;
pub mod publication_pair;
pub mod publication_roles;
pub mod regional_status_proof;
pub mod strict_heads;
pub mod suffix_preimages;
pub mod witness_intake_reconciliation;
pub mod witness_quorum;
pub mod witness_quorum_v2;
