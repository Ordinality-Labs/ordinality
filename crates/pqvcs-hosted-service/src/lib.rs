//! M7 scoped control-plane dispatch, archive/export lifecycle workers, and
//! canonical transport payload helpers.
//!
//! The control-plane adapter binds `HostedScopeService` and `SharedExceptionQueue`
//! to the real M7 transport and the `HostedStateStore` port. Admitted reducer
//! inputs are canonically journaled in the state object and replayed in order
//! after restart.
//!
//! The lifecycle worker is deliberately small and deterministic: authoritative
//! reducer state is loaded by scoped revision, mutated in memory, encoded as a
//! complete canonical snapshot, and committed with compare-and-swap plus a
//! writer fence. Request reservations are scoped and store the exact
//! logical-input digest, so a lost acknowledgement resolves without repeating
//! effects while a rebound request remains a conflict.

#![forbid(unsafe_code)]

// Keep `serde` referenced so `pqvcs-hosted-service` unifies `serde_core`
// features (`result,std`) with `--workspace` and `pqvcs-evidence-gate-adapter`.
use serde as _;

/// M8 scoped external-admission binding for hosted service operations.
pub mod admission;
/// Self-hosted single-tenant appliance bootstrap, policy publish, witness, and export workflows.
pub mod appliance;
/// Isolated self-serve Stripe billing, webhook verification, and ML-DSA-87 license signing.
pub mod billing;
/// M8-2.3 encrypted intake and fail-closed production dispatch.
pub mod ingress;
/// Offline ML-DSA-87 signed commercial license verification and entitlement policy.
pub mod license;

pub mod operations;
/// M8 independently operated witness rotation exchange and integration.
pub mod operators;

/// Durable backup-custody daemon.
pub mod daemon_backup;
/// Shared local-production daemon configuration and mTLS wiring.
pub mod daemon_config;
/// Runtime offline license hot reload and enforcement for enterprise daemons.
pub mod daemon_license;
/// Local redacted telemetry and checkpointed audit daemon.
pub mod daemon_telemetry;
/// Independently configured witness-operator daemon.
pub mod daemon_witness;
/// Canonical client payload builders for the hosted control-plane operations.
pub mod payload;
/// M8 quarantined recovery coordination and canary rollout controls.
pub mod recovery;

mod control_plane;
mod control_plane_audit;
mod daemon_wire;
mod lifecycle;
#[doc(hidden)]
pub mod lifecycle_journal;
mod operator_fanout;

pub use control_plane::{kernel_proof_verifier, ControlPlaneService, ServerClock};
#[doc(hidden)]
pub use control_plane::{snap, Plane, EV_REVIEW, JOURNAL_HEAD_BYTES};
pub use control_plane_audit::{
    hosted_scope_digest, ControlPlaneOperationsAudit, JsonlAuditExporter, SIEM_AUDIT_SCHEMA,
};
pub(crate) use lifecycle::decode_export_artifact;
pub use lifecycle::{
    canonical_input_bytes, decode_archive_payload, decode_export_payload, encode_archive_payload,
    encode_archive_receipt, encode_cancel_receipt, encode_deletion_report, encode_export_artifact,
    inventory_matches, proof_matches_scope, ExpectedArchiveInventory, LifecycleError,
    LifecycleTransactionContext, LifecycleTransportHandler, LifecycleWorker, ARCHIVE_STATE_SUBJECT,
    ARCHIVE_TIME_SUBJECT,
};
pub use lifecycle_journal::{
    LifecycleReadHandle, DEFAULT_LIFECYCLE_COMPACTION_INTERVAL, LIFECYCLE_JOURNAL_HEAD_BYTES,
    LIFECYCLE_JOURNAL_HEAD_TAG,
};
