use super::*;

use pqvcs_hosted_service::daemon_backup::{
    encode_bytes_field, encode_key_field, encode_request, encode_signed_safety_floors,
    encode_u64_field, ACTION_PUT_FLOORS,
};
use pqvcs_hosted_store::custody::CustodyOperator;

use pqvcs_hosted_store::recovery::{
    CustodyReceipt, IndependentRecoveryCustodian, ReadyRestore, RecoveryError, RecoveryJournalHead,
    SealedSnapshot, SignedSafetyFloors, WrappedRecoveryKey,
};
use pqvcs_hosted_store::transaction::{FencedResolution, ImmutableObject, ImmutableWriteReceipt};
use pqvcs_server_foundation::storage::StoragePath;

use pqvcs_server_ops::hosted_operations::{OperationsObservation, OperationsSinkError};

mod helpers;
use helpers::*;

struct AcceptHandler;

impl ServiceHandler for AcceptHandler {
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        HostedResponse::accepted(request.request_id, b"committed-state".to_vec())
    }
    fn handle_authenticated(
        &self,
        _role: PeerRole,
        _identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        HostedResponse::accepted(request.request_id, b"committed-state".to_vec())
    }
}

struct CountingAcceptHandler {
    calls: Arc<std::sync::atomic::AtomicU64>,
}

impl ServiceHandler for CountingAcceptHandler {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }
    fn handle_authenticated(
        &self,
        _role: PeerRole,
        _identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        HostedResponse::accepted(request.request_id, b"committed-state".to_vec())
    }
}

#[derive(Clone, Default)]
struct MemAuditCommitter {
    commits: Arc<std::sync::atomic::AtomicU64>,
}

impl MemAuditCommitter {
    fn commits(&self) -> u64 {
        self.commits.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl AuditAtomicCommitter for MemAuditCommitter {
    fn commit_mutation_with_audit(
        &mut self,
        _mutation: &ScopedMutationFact,
        _audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        let sequence = self
            .commits
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        Ok(AuditCommitReceipt {
            commit_sequence: sequence,
        })
    }
}

struct NullSink;

impl OperationsSink for NullSink {
    fn emit(&mut self, _obs: &OperationsObservation) -> Result<(), OperationsSinkError> {
        Ok(())
    }
}

struct AcceptCoverage;

impl TransactionCoverage for AcceptCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(true)
    }
}

#[derive(Clone, Default)]
struct MemTxStore {
    committed: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, FencedCommitReceipt)>,
    commit_count: Arc<std::sync::atomic::AtomicU64>,
}

impl MemTxStore {
    fn commits(&self) -> u64 {
        self.commit_count.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl FencedTransactionStore for MemTxStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        Ok(
            match self
                .committed
                .get(&(operation.to_vec(), request_id.to_vec()))
            {
                Some((intent, receipt)) => FencedResolution::Committed {
                    intent: intent.clone(),
                    receipt: Box::new(receipt.clone()),
                },
                None => FencedResolution::Absent,
            },
        )
    }
    fn reserve_operation(
        &mut self,
        _intent: &OperationIntent,
        _commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
    fn write_no_replace(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure> {
        stub_write_no_replace(path, bytes)
    }
    fn delete_no_replace(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        stub_delete_no_replace(path, generation, fence)
    }
    fn commit_operation(
        &mut self,
        intent: &OperationIntent,
        _objects: &[ImmutableObject],
        commit: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        self.commit_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let receipt = FencedCommitReceipt {
            revision: commit.expected_revision.saturating_add(1),
            fence: FenceToken::new(commit.expected_fence.get().saturating_add(1)),
            result: commit.result.clone(),
            state_digest: sha384(&commit.state),
            audit_digest: sha384(&commit.audit),
            outbox_digest: [0; 48],
            quota_digest: [0; 48],
            effect_digest: sha384(&commit.state),
        };
        self.committed.insert(
            (intent.operation.clone(), intent.request_id.clone()),
            (intent.clone(), receipt.clone()),
        );
        Ok(receipt)
    }
}

#[derive(Default)]
struct MemRecoveryStore {
    journal: Vec<SealedJournalEntry>,
}

impl RecoveryStore for MemRecoveryStore {
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
        Ok(self.journal.last().map_or(
            RecoveryJournalHead {
                sequence: 0,
                hash: pqvcs_hosted_store::recovery::recovery_genesis(&[9u8; 48]),
            },
            |e| RecoveryJournalHead {
                sequence: e.sequence,
                hash: e.entry_hash,
            },
        ))
    }
    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        _receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        self.journal.push(entry.clone());
        Ok(RecoveryJournalHead {
            sequence: entry.sequence,
            hash: entry.entry_hash,
        })
    }
    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        _receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure> {
        Ok(snapshot.manifest.id())
    }
    fn load_recovery_snapshot(
        &mut self,
        _snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure> {
        Ok(None)
    }
    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
        Ok(self
            .journal
            .iter()
            .filter(|e| e.sequence >= first && e.sequence <= last)
            .cloned()
            .collect())
    }
    fn record_recovery_key_rotation(
        &mut self,
        _key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
    fn begin_quarantine_restore(
        &mut self,
        _restore_id: &[u8],
        _snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure> {
        Ok(1)
    }
    fn mark_quarantine_restore_checked(
        &mut self,
        _ready: &ReadyRestore,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
}

struct TestKeyCustody;

impl RecoveryKeyCustody for TestKeyCustody {
    fn active_key_version(&self, _scope: &[u8; 48]) -> Result<u64, RecoveryError> {
        Ok(1)
    }
    fn key_available(&self, _scope: &[u8; 48], version: u64) -> bool {
        version == 1
    }
    fn encrypt(
        &self,
        _scope: &[u8; 48],
        _version: u64,
        _aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        Ok(plaintext.to_vec())
    }
    fn decrypt(
        &self,
        _scope: &[u8; 48],
        _version: u64,
        _aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        Ok(ciphertext.to_vec())
    }
    fn rotate_key(
        &self,
        _scope: &[u8; 48],
        _prev: u64,
        _next: u64,
    ) -> Result<WrappedRecoveryKey, RecoveryError> {
        Err(RecoveryError::KeyUnavailable)
    }
}

struct AcceptFloorAuth;

impl SafetyFloorAuthenticator for AcceptFloorAuth {
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
        signature == sha384(signing_bytes).as_slice()
    }
}

fn test_separation() -> CustodyOperatorSeparation {
    let op = |n: u8| CustodyOperator {
        operator: [n; 16],
        administration_domain: [n + 10; 16],
        access_domain: [n + 20; 16],
        failure_domain: [n + 30; 16],
    };
    CustodyOperatorSeparation::new(op(1), op(2), op(3), op(4), op(5), op(6)).expect("separation")
}

fn test_ops_and_committer() -> (
    ServiceOperationsAdapter<MemAuditCommitter, NullSink>,
    MemAuditCommitter,
) {
    let slots = IncidentRole::all()
        .into_iter()
        .enumerate()
        .map(|(i, role)| OnCallSlot {
            role,
            primary_alias: operator_alias(&[1; 16], i, false),
            backup_alias: operator_alias(&[2; 16], i, true),
            start_minute: 0,
            end_minute: 10_080,
        })
        .collect();
    let schedule = OnCallSchedule::new(slots).expect("schedule");
    let committer = MemAuditCommitter::default();
    let handle = committer.clone();
    let adapter =
        ServiceOperationsAdapter::new(committer, Some(NullSink), Default::default(), schedule)
            .expect("ops");
    (adapter, handle)
}

fn test_ops() -> ServiceOperationsAdapter<MemAuditCommitter, NullSink> {
    test_ops_and_committer().0
}

fn test_bindings() -> IndependentOperatorBindings {
    IndependentOperatorBindings::new(vec![
        IndependentOperatorBinding {
            operator: [1; 16],
            process_identity: b"op-a".to_vec(),
            key_custody: [11; 16],
            failure_domain: [21; 16],
        },
        IndependentOperatorBinding {
            operator: [2; 16],
            process_identity: b"op-b".to_vec(),
            key_custody: [12; 16],
            failure_domain: [22; 16],
        },
    ])
    .expect("bindings")
}

fn test_request(scope: WireScope, req_id: &[u8]) -> HostedRequest {
    HostedRequest {
        scope,
        operation: "archive".to_owned(),
        request_id: req_id.to_vec(),
        expected_revision: 0,
        payload: b"policy-bytes".to_vec(),
    }
}

#[derive(Clone, Default)]
struct SharedMemRecoveryStore {
    inner: Arc<Mutex<Vec<SealedJournalEntry>>>,
    digests: Arc<Mutex<BTreeMap<[u8; 48], u64>>>,
    fail_next_append: Arc<std::sync::atomic::AtomicBool>,
    read_calls: Arc<std::sync::atomic::AtomicU64>,
    digest_lookup_calls: Arc<std::sync::atomic::AtomicU64>,
}

impl SharedMemRecoveryStore {
    fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    fn read_call_count(&self) -> u64 {
        self.read_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn digest_lookup_count(&self) -> u64 {
        self.digest_lookup_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn reset_counters(&self) {
        self.read_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);
        self.digest_lookup_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);
    }

    fn clear_digest_index(&self) {
        self.digests.lock().unwrap().clear();
    }

    fn insert_digest_entry(&self, digest: [u8; 48], sequence: u64) {
        self.digests.lock().unwrap().insert(digest, sequence);
    }
}

impl RecoveryStore for SharedMemRecoveryStore {
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
        let guard = self.inner.lock().unwrap();
        Ok(guard.last().map_or(
            RecoveryJournalHead {
                sequence: 0,
                hash: pqvcs_hosted_store::recovery::recovery_genesis(&[9u8; 48]),
            },
            |e| RecoveryJournalHead {
                sequence: e.sequence,
                hash: e.entry_hash,
            },
        ))
    }
    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        _receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        if self
            .fail_next_append
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StorageFailure::PermissionDenied);
        }
        self.inner.lock().unwrap().push(entry.clone());
        Ok(RecoveryJournalHead {
            sequence: entry.sequence,
            hash: entry.entry_hash,
        })
    }
    fn append_recovery_journal_with_digest(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        let head = self.append_recovery_journal(entry, receipt)?;
        self.digests
            .lock()
            .unwrap()
            .entry(*coverage_digest)
            .or_insert(entry.sequence);
        Ok(head)
    }
    fn lookup_recovery_journal_digest(
        &mut self,
        coverage_digest: &[u8; 48],
    ) -> Result<pqvcs_hosted_store::recovery::RecoveryJournalDigestLookup, StorageFailure> {
        self.digest_lookup_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let digests = self.digests.lock().unwrap();
        Ok(pqvcs_hosted_store::recovery::RecoveryJournalDigestLookup {
            matched_sequence: digests.get(coverage_digest).copied(),
            lowest_indexed_sequence: digests.values().copied().min(),
        })
    }
    fn record_recovery_journal_digests(
        &mut self,
        entries: &[([u8; 48], u64)],
    ) -> Result<(), StorageFailure> {
        let mut digests = self.digests.lock().unwrap();
        for (digest, sequence) in entries {
            digests.entry(*digest).or_insert(*sequence);
        }
        Ok(())
    }
    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        _receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure> {
        Ok(snapshot.manifest.id())
    }
    fn load_recovery_snapshot(
        &mut self,
        _snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure> {
        Ok(None)
    }
    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
        self.read_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .iter()
            .filter(|e| e.sequence >= first && e.sequence <= last)
            .cloned()
            .collect())
    }
    fn record_recovery_key_rotation(
        &mut self,
        _key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
    fn begin_quarantine_restore(
        &mut self,
        _restore_id: &[u8],
        _snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure> {
        Ok(1)
    }
    fn mark_quarantine_restore_checked(
        &mut self,
        _ready: &ReadyRestore,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
}

fn seed_test_floors(service: &Arc<BackupCustodyService>, wire: &WireScope, scope: [u8; 48]) {
    let daemon_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(wire);
    let mut signed = SignedSafetyFloors {
        scope,
        floors: SafetyFloors::zero(),
        signature: Vec::new(),
    };
    signed.signature = sha384(&signed.signing_bytes()).to_vec();
    let floor_payload = encode_request(ACTION_PUT_FLOORS, |out| {
        encode_key_field(out, &daemon_scope);
        encode_u64_field(out, 1);
        encode_bytes_field(out, &encode_signed_safety_floors(&signed));
    });
    service
        .handle_authenticated(
            PeerRole::Client,
            "seed",
            HostedRequest {
                scope: wire.clone(),
                operation: "archive".to_owned(),
                request_id: b"seed-floors".to_vec(),
                expected_revision: 0,
                payload: floor_payload,
            },
        )
        .expect("seed floors");
}

fn sample_receipt(revision: u64, tag: &[u8]) -> FencedCommitReceipt {
    FencedCommitReceipt {
        revision,
        fence: FenceToken::new(revision),
        result: b"ok".to_vec(),
        state_digest: sha384(tag),
        audit_digest: sha384(tag),
        outbox_digest: [0; 48],
        quota_digest: [0; 48],
        effect_digest: sha384(tag),
    }
}

mod part_1;

mod part_2;

mod part_3;

mod part_4;
