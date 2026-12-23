//! `pqvcs-server-identity`: Sans-I/O server identity replay, certificates, signing, delegations and hard authorization.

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

pub mod action_v2;
pub mod agentrun;
pub mod agentrun_boundary;
pub mod approval_basis;
pub mod approval_v2;
pub mod authority_event;
pub mod certificate_lifecycle;
pub mod checkpoint_v2;
pub mod delegation_revocation;
pub mod delegation_v2;
pub mod e5_attachment;
#[doc(hidden)]
pub mod encoding;
pub mod endorsement;
pub mod epoch_zero_policy;
#[doc(hidden)]
pub mod field_wire;
#[doc(hidden)]
pub mod governance_test_fixtures;
pub mod hard_authorization;
pub mod http_request;
pub mod identity_replay;
pub mod identity_v2;
pub mod lineage_stop;
pub mod logkeycert_v2;
pub mod metadata_admission;
pub mod recovery_authorization;
pub mod recovery_claim;
pub mod repo_binding;
pub mod root_activation_replay;
pub mod root_transition;
pub mod rootdigest_v2;
pub mod run_delegation_guard;
pub mod sign;
pub mod strict_cert_fixtures;
pub mod strict_hss_l1;
pub mod verify;
