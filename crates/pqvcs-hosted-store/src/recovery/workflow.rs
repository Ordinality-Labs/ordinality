use std::{error::Error, fmt};

use pqvcs_server_error::StorageFailure;

use crate::{sha384, MAX_ID_BYTES};

use super::types::{
    covers, AuthenticatedSafetyFloors, RecoveryKeyCustody, RecoveryManifestAuthenticator,
    SafetyFloorAuthenticator, SafetyFloors, SealedJournalEntry, SealedSnapshot, SignedSafetyFloors,
    WrappedRecoveryKey, EVIDENCE_TAG, HEAD_TAG, MAX_RECOVERY_BYTES, MAX_RECOVERY_JOURNAL_ENTRIES,
    SIGNATURE_LIMIT,
};

/// Hash-chain head for one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryJournalHead {
    /// Last committed sequence.
    pub sequence: u64,
    /// Hash of the last committed record, or scope genesis at sequence zero.
    pub hash: [u8; 48],
}

/// Opaque, bounded reference to a durable copy in independent custody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyReceipt(Vec<u8>);

impl CustodyReceipt {
    /// Creates a nonempty bounded receipt returned by an independent custodian.
    pub fn new(bytes: Vec<u8>) -> Result<Self, RecoveryError> {
        if bytes.is_empty() || bytes.len() > SIGNATURE_LIMIT {
            return Err(RecoveryError::CustodyUnavailable);
        }
        Ok(Self(bytes))
    }

    /// Returns opaque receipt bytes for storage in the audit trail.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Separate failure-domain storage. Successful writes must be durable before
/// return, and reads must return the exact bytes just written.
pub trait IndependentRecoveryCustodian {
    /// Stores one sealed snapshot in the independent recovery domain.
    fn store_snapshot(&self, snapshot: &SealedSnapshot) -> Result<CustodyReceipt, RecoveryError>;
    /// Reads a snapshot by exact scope and manifest digest.
    fn read_snapshot(
        &self,
        scope: &[u8; 48],
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, RecoveryError>;
    /// Stores one committed journal entry in the independent recovery domain.
    fn store_journal_entry(
        &self,
        entry: &SealedJournalEntry,
    ) -> Result<CustodyReceipt, RecoveryError>;
    /// Reads an exact bounded journal interval.
    fn read_journal(
        &self,
        scope: &[u8; 48],
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, RecoveryError>;
    /// Returns the independent committed journal head.
    fn journal_head(&self, scope: &[u8; 48]) -> Result<RecoveryJournalHead, RecoveryError>;
    /// Returns latest signed high-water marks.
    fn safety_floors(&self, scope: &[u8; 48]) -> Result<SignedSafetyFloors, RecoveryError>;
}

/// Point-lookup result against the durable recovery journal commit digest index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecoveryJournalDigestLookup {
    /// Indexed journal sequence matching the queried coverage digest, if any.
    pub matched_sequence: Option<u64>,
    /// Lowest journal sequence currently indexed for this scope, if any.
    pub lowest_indexed_sequence: Option<u64>,
}

/// Durable local persistence surface for recovery artifacts and quarantine state.
/// The checked state remains quarantined; this trait has no traffic-enable method.
pub trait RecoveryStore {
    /// Reads this scope's durable journal head.
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure>;
    /// Appends one contiguous record after independent replication and read-back.
    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure>;
    /// Appends one contiguous record and durably indexes its commit coverage
    /// digest in the same atomic transaction.
    fn append_recovery_journal_with_digest(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        let _ = coverage_digest;
        self.append_recovery_journal(entry, receipt)
    }
    /// Looks up a commit coverage digest in this scope's durable digest index,
    /// returning any matched sequence together with the lowest indexed sequence.
    fn lookup_recovery_journal_digest(
        &mut self,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalDigestLookup, StorageFailure> {
        let _ = coverage_digest;
        Ok(RecoveryJournalDigestLookup::default())
    }
    /// Backfills `(coverage_digest, sequence)` mappings discovered while
    /// scanning pre-existing unindexed legacy journal entries.
    fn record_recovery_journal_digests(
        &mut self,
        entries: &[([u8; 48], u64)],
    ) -> Result<(), StorageFailure> {
        let _ = entries;
        Ok(())
    }
    /// Stores an encrypted snapshot whose sequence and hash match the local journal head.
    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure>;
    /// Fresh-connection read-back of a snapshot with local digests checked.
    fn load_recovery_snapshot(
        &mut self,
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure>;
    /// Fresh-connection read-back of a bounded journal range, rejecting gaps.
    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure>;
    /// Persists exactly the next externally wrapped key version for this scope.
    fn record_recovery_key_rotation(
        &mut self,
        key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure>;
    /// Creates a quarantine job and advances this scope's writer fence.
    fn begin_quarantine_restore(
        &mut self,
        restore_id: &[u8],
        snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure>;
    /// Marks a validated result as checked while retaining quarantine.
    fn mark_quarantine_restore_checked(
        &mut self,
        ready: &ReadyRestore,
    ) -> Result<(), StorageFailure>;
}

/// Restore evidence constructible only after all recovery checks pass.
#[derive(Debug)]
pub struct ReadyRestore {
    pub(super) restore_id: Vec<u8>,
    pub(super) snapshot_id: [u8; 48],
    pub(super) sequence: u64,
    pub(super) fence: u64,
    pub(super) key_version: u64,
    pub(super) evidence_digest: [u8; 48],
}

impl ReadyRestore {
    /// Returns the quarantine restore operation identifier.
    pub fn restore_id(&self) -> &[u8] {
        &self.restore_id
    }

    /// Returns the validated snapshot manifest identifier.
    pub const fn snapshot_id(&self) -> &[u8; 48] {
        &self.snapshot_id
    }

    /// Returns the validated end journal sequence.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the fresh writer fence allocated to this recovery generation.
    pub const fn fence(&self) -> u64 {
        self.fence
    }

    /// Returns the newest key version required by recovered bytes.
    pub const fn key_version(&self) -> u64 {
        self.key_version
    }

    /// Returns the validated restore evidence digest.
    pub const fn evidence_digest(&self) -> &[u8; 48] {
        &self.evidence_digest
    }
}

/// Non-secret receipt for a restore that passed checks and remains quarantined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRestoreReceipt {
    /// Restore operation identifier.
    pub restore_id: Vec<u8>,
    /// Snapshot manifest identifier.
    pub snapshot_id: [u8; 48],
    /// Last committed journal sequence recovered.
    pub sequence: u64,
    /// Fresh writer fence allocated to this recovery generation.
    pub fence: u64,
    /// Newest scoped key version needed by the recovered bytes.
    pub key_version: u64,
    /// Digest binding the validated inputs and reconciliation evidence.
    pub evidence_digest: [u8; 48],
    /// Number of acknowledged subjects compared by the reconciler.
    pub acknowledged_subjects: u64,
    /// Number of pending intents discovered in committed state.
    pub pending_intents: u64,
    /// Number of pending intents reconciled without reissue.
    pub reconciled_pending: u64,
}

/// Evidence returned by the service-specific pending-work reconciler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconciliationEvidence {
    /// Number of acknowledged subjects compared exactly.
    pub acknowledged_subjects: u64,
    /// Number of pending intents discovered.
    pub pending_intents: u64,
    /// Number of pending intents reconciled to authoritative results.
    pub reconciled_pending: u64,
    /// Digest of the rebuilt committed state after replay.
    pub state_digest: [u8; 48],
}

/// Authorization boundary for recovery operators. Any uncertainty must return false.
pub trait RestoreAccessControl {
    /// Returns true only when this exact scope and restore operation are currently authorized.
    fn restore_allowed(&self, scope: &[u8; 48], restore_id: &[u8]) -> bool;
}

/// Service-specific reducer that rebuilds state and resolves pending intents without reissue.
pub trait PendingWorkReconciler {
    /// Replays committed snapshot and journal plaintext in quarantine.
    fn reconcile_pending_work(
        &mut self,
        scope: &[u8; 48],
        snapshot_state: &[u8],
        journal_records: &[Vec<u8>],
    ) -> Result<ReconciliationEvidence, RecoveryError>;
}

/// Recovery protocol validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    /// A bounded or canonical input was malformed.
    Malformed(&'static str),
    /// A record does not bind the exact requested hosted scope.
    ScopeMismatch,
    /// A manifest or ciphertext digest is corrupt.
    CorruptManifest,
    /// A custody signature is missing or invalid.
    InvalidSignature,
    /// Restore access is missing, expired, or revoked.
    AccessRevoked,
    /// A scoped key is missing, revoked, or retired.
    KeyUnavailable,
    /// A sequence is missing from the requested contiguous range.
    JournalGap {
        /// Sequence required by the contiguous chain.
        expected: u64,
        /// Sequence actually present.
        actual: u64,
    },
    /// A hash or byte conflict exists at one journal sequence.
    JournalConflict {
        /// Sequence at which the conflict was detected.
        sequence: u64,
    },
    /// One safety floor is not covered.
    SafetyFloorNotCovered(&'static str),
    /// A restore check refused readiness.
    RestoreCheckFailed(&'static str),
    /// Separate custody is unavailable or did not reread exact bytes.
    CustodyUnavailable,
    /// Durable recovery storage failed or contradicted its read-back.
    StorageFailed,
    /// A delegated crypto, signature, or replay provider failed closed.
    ProviderUnavailable,
}

impl RecoveryError {
    /// Stable machine-readable recovery error code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed(_) => "ERR_RECOVERY_MALFORMED",
            Self::ScopeMismatch => "ERR_RECOVERY_SCOPE",
            Self::CorruptManifest => "ERR_RECOVERY_MANIFEST",
            Self::InvalidSignature => "ERR_RECOVERY_SIGNATURE",
            Self::AccessRevoked => "ERR_RECOVERY_ACCESS_REVOKED",
            Self::KeyUnavailable => "ERR_RECOVERY_KEY_UNAVAILABLE",
            Self::JournalGap { .. } => "ERR_RECOVERY_JOURNAL_GAP",
            Self::JournalConflict { .. } => "ERR_RECOVERY_JOURNAL_CONFLICT",
            Self::SafetyFloorNotCovered(_) => "ERR_RECOVERY_FLOOR_NOT_COVERED",
            Self::RestoreCheckFailed(_) => "ERR_RECOVERY_CHECK_FAILED",
            Self::CustodyUnavailable => "ERR_RECOVERY_CUSTODY_UNAVAILABLE",
            Self::StorageFailed => "ERR_RECOVERY_STORAGE",
            Self::ProviderUnavailable => "ERR_RECOVERY_PROVIDER_UNAVAILABLE",
        }
    }
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(field)
            | Self::SafetyFloorNotCovered(field)
            | Self::RestoreCheckFailed(field) => write!(f, "{}: {field}", self.code()),
            Self::JournalGap { expected, actual } => {
                write!(f, "{}: expected {expected}, found {actual}", self.code())
            }
            Self::JournalConflict { sequence } => {
                write!(f, "{} at sequence {sequence}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}
impl Error for RecoveryError {}

/// Deterministic genesis hash for a scope with no journal entries.
pub fn recovery_genesis(scope: &[u8; 48]) -> [u8; 48] {
    let mut bytes = HEAD_TAG.to_vec();
    bytes.extend_from_slice(scope);
    sha384(&bytes)
}

/// Opens and verifies a complete journal suffix from a snapshot to a known head.
pub fn open_journal_range<K: RecoveryKeyCustody + ?Sized>(
    scope: &[u8; 48],
    start_sequence: u64,
    start_hash: [u8; 48],
    entries: &[SealedJournalEntry],
    expected_end: RecoveryJournalHead,
    keys: &K,
) -> Result<(Vec<Vec<u8>>, SafetyFloors), RecoveryError> {
    let count =
        u64::try_from(entries.len()).map_err(|_| RecoveryError::Malformed("journal count"))?;
    let end = start_sequence
        .checked_add(count)
        .ok_or(RecoveryError::Malformed("journal sequence overflow"))?;
    if entries.len() > MAX_RECOVERY_JOURNAL_ENTRIES || end != expected_end.sequence {
        return Err(RecoveryError::JournalGap {
            expected: expected_end.sequence,
            actual: end,
        });
    }
    let mut previous = start_hash;
    let mut clear_records = Vec::with_capacity(entries.len());
    let mut floors = None;
    for (index, entry) in entries.iter().enumerate() {
        let offset =
            u64::try_from(index).map_err(|_| RecoveryError::Malformed("journal sequence"))?;
        let expected = start_sequence
            .checked_add(offset)
            .and_then(|n| n.checked_add(1))
            .ok_or(RecoveryError::Malformed("journal sequence overflow"))?;
        if entry.sequence != expected {
            return Err(RecoveryError::JournalGap {
                expected,
                actual: entry.sequence,
            });
        }
        if entry.previous_hash != previous {
            return Err(RecoveryError::JournalConflict { sequence: expected });
        }
        clear_records.push(entry.open(scope, keys)?);
        previous = entry.entry_hash;
        floors = Some(entry.floors);
    }
    if previous != expected_end.hash {
        return Err(RecoveryError::JournalConflict {
            sequence: expected_end.sequence,
        });
    }
    Ok((clear_records, floors.unwrap_or(SafetyFloors::zero())))
}

/// Compares every recovered mark with independently authenticated minimums.
pub fn compare_safety_floors(
    recovered: SafetyFloors,
    required: AuthenticatedSafetyFloors,
) -> Result<(), RecoveryError> {
    let min = required.floors();
    if !covers(recovered.policy, min.policy) {
        return Err(RecoveryError::SafetyFloorNotCovered("policy"));
    }
    if !covers(recovered.roster, min.roster) {
        return Err(RecoveryError::SafetyFloorNotCovered("roster"));
    }
    if !covers(recovered.publication, min.publication) {
        return Err(RecoveryError::SafetyFloorNotCovered("publication"));
    }
    if !covers(recovered.writer_fence, min.writer_fence) {
        return Err(RecoveryError::SafetyFloorNotCovered("writer-fence"));
    }
    if !covers(recovered.deletion, min.deletion) {
        return Err(RecoveryError::SafetyFloorNotCovered("deletion"));
    }
    if !covers(recovered.revocation, min.revocation) {
        return Err(RecoveryError::SafetyFloorNotCovered("revocation"));
    }
    if !covers(recovered.cancellation, min.cancellation) {
        return Err(RecoveryError::SafetyFloorNotCovered("cancellation"));
    }
    Ok(())
}

/// Replicates and rereads an encrypted snapshot before persisting its local copy.
pub fn replicate_snapshot_before_ack<
    S: RecoveryStore + ?Sized,
    C: IndependentRecoveryCustodian + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    snapshot: &SealedSnapshot,
) -> Result<[u8; 48], StorageFailure> {
    let receipt = custodian
        .store_snapshot(snapshot)
        .map_err(|_| crate::UNAVAILABLE)?;
    let remote = custodian
        .read_snapshot(&snapshot.manifest.scope, &snapshot.manifest.id())
        .map_err(|_| crate::UNAVAILABLE)?
        .ok_or(crate::UNAVAILABLE)?;
    if remote != *snapshot {
        return Err(StorageFailure::Corrupted);
    }
    store.store_recovery_snapshot(snapshot, &receipt)
}

/// Replicates and rereads a committed journal record before the caller acknowledges it.
pub fn replicate_journal_before_ack<
    S: RecoveryStore + ?Sized,
    C: IndependentRecoveryCustodian + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    entry: &SealedJournalEntry,
) -> Result<RecoveryJournalHead, StorageFailure> {
    let receipt = custodian
        .store_journal_entry(entry)
        .map_err(|_| crate::UNAVAILABLE)?;
    let remote = custodian
        .read_journal(&entry.scope, entry.sequence, entry.sequence)
        .map_err(|_| crate::UNAVAILABLE)?;
    if remote.as_slice() != std::slice::from_ref(entry) {
        return Err(StorageFailure::Corrupted);
    }
    store.append_recovery_journal(entry, &receipt)
}

/// Rotates a scoped data key by controlled external rewrap and records the exact next version.
pub fn rotate_scoped_key<S: RecoveryStore + ?Sized, K: RecoveryKeyCustody + ?Sized>(
    store: &mut S,
    keys: &K,
    scope: &[u8; 48],
) -> Result<WrappedRecoveryKey, RecoveryError> {
    let active = keys.active_key_version(scope)?;
    if active == 0 || !keys.key_available(scope, active) {
        return Err(RecoveryError::KeyUnavailable);
    }
    let next = active
        .checked_add(1)
        .ok_or(RecoveryError::Malformed("key version overflow"))?;
    let wrapped = keys.rotate_key(scope, active, next)?;
    validate_wrapped_key(scope, &wrapped)?;
    store
        .record_recovery_key_rotation(&wrapped)
        .map_err(|_| RecoveryError::StorageFailed)?;
    Ok(wrapped)
}

/// Validates, fences, replays, reconciles, and marks one restore checked while retaining quarantine.
/// This function deliberately has no traffic-routing effect.
#[allow(clippy::too_many_arguments)]
pub fn quarantine_restore<
    S: RecoveryStore + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    M: RecoveryManifestAuthenticator + ?Sized,
    C: IndependentRecoveryCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    A: RestoreAccessControl + ?Sized,
    R: PendingWorkReconciler + ?Sized,
>(
    scope: &[u8; 48],
    restore_id: &[u8],
    snapshot_id: &[u8; 48],
    store: &mut S,
    keys: &K,
    manifest_auth: &M,
    custodian: &C,
    floor_auth: &F,
    access: &A,
    reconciler: &mut R,
) -> Result<QuarantineRestoreReceipt, RecoveryError> {
    check_restore_id(restore_id)?;
    if !access.restore_allowed(scope, restore_id) {
        return Err(RecoveryError::AccessRevoked);
    }
    let fence = store
        .begin_quarantine_restore(restore_id, snapshot_id)
        .map_err(|_| RecoveryError::StorageFailed)?;

    let local = store
        .load_recovery_snapshot(snapshot_id)
        .map_err(|_| RecoveryError::StorageFailed)?
        .ok_or(RecoveryError::RestoreCheckFailed("snapshot-missing"))?;
    if &local.manifest.scope != scope {
        return Err(RecoveryError::ScopeMismatch);
    }
    if local.manifest.id() != *snapshot_id {
        return Err(RecoveryError::CorruptManifest);
    }
    let independent = custodian
        .read_snapshot(scope, snapshot_id)?
        .ok_or(RecoveryError::CustodyUnavailable)?;
    if independent != local {
        return Err(RecoveryError::CorruptManifest);
    }
    let snapshot_plaintext = local.open(scope, keys, manifest_auth)?;

    let local_head = store
        .recovery_journal_head()
        .map_err(|_| RecoveryError::StorageFailed)?;
    let independent_head = custodian.journal_head(scope)?;
    if local_head != independent_head {
        return Err(RecoveryError::JournalConflict {
            sequence: local_head.sequence.max(independent_head.sequence),
        });
    }
    if local_head.sequence < local.manifest.sequence {
        return Err(RecoveryError::JournalGap {
            expected: local.manifest.sequence,
            actual: local_head.sequence,
        });
    }

    let entries = if local_head.sequence == local.manifest.sequence {
        Vec::new()
    } else {
        let first = local
            .manifest
            .sequence
            .checked_add(1)
            .ok_or(RecoveryError::Malformed("journal sequence overflow"))?;
        let local_entries = store
            .read_recovery_journal(first, local_head.sequence)
            .map_err(|_| RecoveryError::StorageFailed)?;
        let independent_entries = custodian.read_journal(scope, first, local_head.sequence)?;
        if independent_entries != local_entries {
            return Err(RecoveryError::JournalConflict {
                sequence: local_head.sequence,
            });
        }
        local_entries
    };
    let (journal_plaintexts, _) = open_journal_range(
        scope,
        local.manifest.sequence,
        local.manifest.journal_head,
        &entries,
        local_head,
        keys,
    )?;

    let mut recovered_floors = local.manifest.floors;
    let mut newest_key_version = local.manifest.key_version;
    for entry in &entries {
        if entry.key_version < newest_key_version {
            return Err(RecoveryError::RestoreCheckFailed("key-version-regression"));
        }
        if !entry.floors.covers(recovered_floors) {
            return Err(RecoveryError::RestoreCheckFailed("safety-floor-regression"));
        }
        newest_key_version = entry.key_version;
        recovered_floors = entry.floors;
    }

    let signed = custodian.safety_floors(scope)?;
    let required = AuthenticatedSafetyFloors::verify(&signed, *scope, floor_auth)?;
    compare_safety_floors(recovered_floors, required)?;

    if !access.restore_allowed(scope, restore_id) {
        return Err(RecoveryError::AccessRevoked);
    }
    let reconciliation =
        reconciler.reconcile_pending_work(scope, &snapshot_plaintext, &journal_plaintexts)?;
    if reconciliation.reconciled_pending > reconciliation.pending_intents {
        return Err(RecoveryError::RestoreCheckFailed("pending-reconciliation"));
    }
    let evidence_digest = restore_evidence_digest(
        scope,
        restore_id,
        snapshot_id,
        local_head.sequence,
        fence,
        newest_key_version,
        recovered_floors,
        reconciliation,
    );
    let ready = ReadyRestore {
        restore_id: restore_id.to_vec(),
        snapshot_id: *snapshot_id,
        sequence: local_head.sequence,
        fence,
        key_version: newest_key_version,
        evidence_digest,
    };
    store
        .mark_quarantine_restore_checked(&ready)
        .map_err(|_| RecoveryError::StorageFailed)?;
    Ok(QuarantineRestoreReceipt {
        restore_id: restore_id.to_vec(),
        snapshot_id: *snapshot_id,
        sequence: local_head.sequence,
        fence,
        key_version: newest_key_version,
        evidence_digest,
        acknowledged_subjects: reconciliation.acknowledged_subjects,
        pending_intents: reconciliation.pending_intents,
        reconciled_pending: reconciliation.reconciled_pending,
    })
}

pub(super) fn validate_wrapped_key(
    scope: &[u8; 48],
    key: &WrappedRecoveryKey,
) -> Result<(), RecoveryError> {
    if &key.scope != scope {
        return Err(RecoveryError::ScopeMismatch);
    }
    if key.version == 0 || key.previous_version.checked_add(1) != Some(key.version) {
        return Err(RecoveryError::Malformed("key rotation version"));
    }
    if key.wrapped_key.is_empty()
        || key.wrapped_key.len() > MAX_RECOVERY_BYTES
        || key.custody_receipt.is_empty()
        || key.custody_receipt.len() > SIGNATURE_LIMIT
    {
        return Err(RecoveryError::Malformed("wrapped key"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn restore_evidence_digest(
    scope: &[u8; 48],
    restore_id: &[u8],
    snapshot_id: &[u8; 48],
    sequence: u64,
    fence: u64,
    key_version: u64,
    floors: SafetyFloors,
    reconciliation: ReconciliationEvidence,
) -> [u8; 48] {
    let mut bytes = EVIDENCE_TAG.to_vec();
    bytes.extend_from_slice(scope);
    bytes.extend_from_slice(&(restore_id.len() as u64).to_be_bytes());
    bytes.extend_from_slice(restore_id);
    bytes.extend_from_slice(snapshot_id);
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&fence.to_be_bytes());
    bytes.extend_from_slice(&key_version.to_be_bytes());
    floors.encode(&mut bytes);
    bytes.extend_from_slice(&reconciliation.acknowledged_subjects.to_be_bytes());
    bytes.extend_from_slice(&reconciliation.pending_intents.to_be_bytes());
    bytes.extend_from_slice(&reconciliation.reconciled_pending.to_be_bytes());
    bytes.extend_from_slice(&reconciliation.state_digest);
    sha384(&bytes)
}

fn check_restore_id(bytes: &[u8]) -> Result<(), RecoveryError> {
    if bytes.is_empty() || bytes.len() > MAX_ID_BYTES {
        Err(RecoveryError::Malformed("restore id"))
    } else {
        Ok(())
    }
}

pub(super) fn check_bytes(bytes: &[u8]) -> Result<(), RecoveryError> {
    if bytes.is_empty() || bytes.len() > MAX_RECOVERY_BYTES {
        Err(RecoveryError::Malformed("recovery payload size"))
    } else {
        Ok(())
    }
}
