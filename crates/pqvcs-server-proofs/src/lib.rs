//! `pqvcs-server-proofs`: Sans-I/O server proofs facade.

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

pub use pqvcs_server_proofs_custody::floor_custody::FloorPrefixValidator;
pub use pqvcs_server_proofs_custody::{
    external_pin, floor_custody, genesis_container, intake_fence,
};

pub use pqvcs_server_proofs_core::{
    bootstrap_validator, cold_trust, issuance_seal, manifest_subject_replay, native_role_paths,
    note_time, object_role_closure, projected_carrier, proof_composition, proof_preimage,
    publication_roles, strict_heads, suffix_preimages,
};

pub use pqvcs_server_proofs_change::{change_proof, durable_acceptance, offline_bundle};

pub use pqvcs_server_proofs_witness::{
    hosted_witness, publication_pair, witness_intake_reconciliation, witness_quorum,
    witness_quorum_v2,
};

pub use pqvcs_server_proofs_aux::{
    bounded_proof_harness, marker_verifier, merkle_projection, proof_checkpoints, proof_serving,
    regional_status_proof,
};
