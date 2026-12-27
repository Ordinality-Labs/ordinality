//! `pqvcs-server-proofs-core`: Sans-I/O server core proof composition, preimages, role paths and note time.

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
pub mod cold_trust;
pub mod issuance_seal;
pub mod manifest_subject_replay;
pub mod native_role_paths;
pub mod note_time;
pub mod object_role_closure;
pub mod projected_carrier;
pub mod proof_composition;
pub mod proof_preimage;
pub mod publication_roles;
pub mod strict_heads;
pub mod suffix_preimages;
