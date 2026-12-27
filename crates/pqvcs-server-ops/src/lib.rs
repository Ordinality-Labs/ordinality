//! `pqvcs-server-ops`: Sans-I/O server foundation-only operations facade.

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

#[doc(hidden)]
pub use pqvcs_server_ops_core::path;
pub use pqvcs_server_ops_core::{
    bound_time, cas, dag_bases, envelope_v2, group_boundary, hold_approval, land_receipt,
    legal_hold, legal_hold_order, locator, merge, merge_conflict, policy_receipt, redacted,
    redaction, release_manifest, review_verdict, strict_witness,
};

pub use pqvcs_server_hosted_ops::{hosted_incident, hosted_operations, hosted_terms};

pub use pqvcs_server_ops_workflows::{
    check_stmt, conditional_companion, evidence_manifest, fork_evidence, history_horizon,
    hold_subject, intent, log_bootstrap, monitor_state, operations_automation,
    persistence_checkpoint, profile_promotion, protected_admission_checkpoint, quota, reserved,
    rule_manifest, scan_evidence, scan_input, scheduler, unpublished_work,
};
#[doc(hidden)]
pub use pqvcs_server_ops_workflows::{
    checkpoint_validation, ci_coordinator, ci_retries, m8_cutover, reserved_checkpoint,
    reserved_hash, reserved_work, transport_negotiation, trusted_workflow,
};
