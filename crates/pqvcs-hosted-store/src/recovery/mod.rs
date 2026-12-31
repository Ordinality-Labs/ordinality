//! Scope-bound backup sealing and quarantine restore controls.
//!
//! This module stores ciphertext and authenticated metadata only. Plaintext
//! data keys, manifest signing keys, safety-floor signing keys, and the
//! separate backup copy are supplied through external custody adapters.

#[cfg(feature = "postgres")]
mod pg_store;
mod types;
mod workflow;

#[cfg(any(feature = "postgres", test))]
pub(crate) use types::RECOVERY_SCHEMA_SQL;
pub use types::{
    AuthenticatedSafetyFloors, RecoveryKeyCustody, RecoveryManifestAuthenticator, SafetyFloor,
    SafetyFloorAuthenticator, SafetyFloors, SealedJournalEntry, SealedSnapshot, SignedSafetyFloors,
    SnapshotManifest, WrappedRecoveryKey, MAX_RECOVERY_BYTES, MAX_RECOVERY_JOURNAL_ENTRIES,
};
pub use workflow::{
    compare_safety_floors, open_journal_range, quarantine_restore, recovery_genesis,
    replicate_journal_before_ack, replicate_snapshot_before_ack, rotate_scoped_key, CustodyReceipt,
    IndependentRecoveryCustodian, PendingWorkReconciler, QuarantineRestoreReceipt, ReadyRestore,
    ReconciliationEvidence, RecoveryError, RecoveryJournalDigestLookup, RecoveryJournalHead,
    RecoveryStore, RestoreAccessControl,
};

#[cfg(test)]
use crate::sha384;
#[cfg(test)]
use pqvcs_server_error::StorageFailure;

#[cfg(test)]
mod tests;
