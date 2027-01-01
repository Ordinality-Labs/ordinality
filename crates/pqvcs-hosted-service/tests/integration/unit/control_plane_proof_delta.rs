use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use pqvcs_hosted_net::{HostedRequest, PeerRole, ServiceHandler};
use pqvcs_hosted_service::{
    kernel_proof_verifier, payload, ControlPlaneOperationsAudit, ControlPlaneService,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, ImmutableObject,
    ImmutableWriteReceipt, OperationIntent, TransactionCoverage,
};
use pqvcs_hosted_store::{HostedAuditReplay, StateSnapshot};
use pqvcs_hosted_store_test_support::{
    delegate_hosted_state_store, unavailable_error, FailureMode, InMemoryHostedStateStore,
    InMemoryStoreConfig,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_server_error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{FenceToken, StoragePath};
use pqvcs_server_proofs_change::change_proof::{
    canonical_policy_digest, decode as proof_decode, encode as proof_encode, PccValue,
    ProofSignatureVerifier, RecordKind, SignatureVerificationRefusal, SignatureVerificationRequest,
};
use pqvcs_wire::hosted_enrollment::HostedScope;

use super::control_plane_proof_delta_fixture::{set_field, signed_proof_fixture};
use crate::support::control_plane_harness::{preview, scope_for_proof, wire};

#[derive(Debug)]
struct CountingVerifier {
    inner: Arc<dyn ProofSignatureVerifier>,
    single_calls: Arc<AtomicUsize>,
    batch_calls: Arc<AtomicUsize>,
}

impl CountingVerifier {
    fn new() -> (Arc<Self>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let single_calls = Arc::new(AtomicUsize::new(0));
        let batch_calls = Arc::new(AtomicUsize::new(0));
        let verifier = Arc::new(Self {
            inner: kernel_proof_verifier(),
            single_calls: Arc::clone(&single_calls),
            batch_calls: Arc::clone(&batch_calls),
        });
        (verifier, single_calls, batch_calls)
    }
}

impl ProofSignatureVerifier for CountingVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        self.single_calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .verify_signature(algorithm, public_key, payload, signature)
    }

    fn verify_signatures_batch(
        &self,
        requests: &[SignatureVerificationRequest<'_>],
    ) -> Vec<Result<(), SignatureVerificationRefusal>> {
        self.batch_calls.fetch_add(1, Ordering::SeqCst);
        self.single_calls
            .fetch_add(requests.len(), Ordering::SeqCst);
        self.inner.verify_signatures_batch(requests)
    }
}

#[derive(Debug)]
struct TripwireVerifier;

impl ProofSignatureVerifier for TripwireVerifier {
    fn verify_signature(
        &self,
        _algorithm: &[u8],
        _public_key: &[u8],
        _payload: &[u8],
        _signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        panic!("sync_from_plane must never invoke verify_signature on read_state.queue");
    }

    fn verify_signatures_batch(
        &self,
        _requests: &[SignatureVerificationRequest<'_>],
    ) -> Vec<Result<(), SignatureVerificationRefusal>> {
        panic!("sync_from_plane must never invoke verify_signatures_batch on read_state.queue");
    }
}

fn canonical_digest_duplicate(proof_bytes: &[u8]) -> Vec<u8> {
    let mut env = proof_decode(proof_bytes).unwrap();
    let result = env
        .records
        .iter_mut()
        .find(|r| r.kind == RecordKind::Result)
        .unwrap();
    set_field(result, 5, PccValue::Bytes(b"canon-dup-variant".to_vec()));
    let dup_bytes = proof_encode(&env).unwrap();
    assert_ne!(proof_bytes, dup_bytes.as_slice());
    assert_eq!(
        proof_decode(proof_bytes).unwrap().transport_digest,
        proof_decode(&dup_bytes).unwrap().transport_digest
    );
    dup_bytes
}

fn signed_policy_release(key: &KeyPair, scope: &HostedScope, epoch: u64) -> (Vec<u8>, Vec<u8>) {
    let policy_bytes = format!("delta-test-policy-{epoch}").into_bytes();
    let digest = canonical_policy_digest(&policy_bytes);
    let record = HostedPolicyRelease {
        team_id: scope.team_id.to_vec(),
        repository: scope.repository.repository_id.to_vec(),
        branch_or_target: scope.target.clone(),
        policy_id: vec![0x99; 48],
        epoch,
        version: epoch,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: Vec::new(),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&record, key, Profile::Strict).unwrap();
    let bytes = StoredRecord::from_signed(&signed).encode().unwrap();
    let key_file = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .unwrap();
    (key_file, bytes)
}

fn run_single_verify_and_index_parity_suite<S>(
    service: &ControlPlaneService<S>,
    scope: &HostedScope,
    enroll_kp: &KeyPair,
    device_kp: &KeyPair,
    agent_kp: &KeyPair,
    single_calls: &Arc<AtomicUsize>,
    batch_calls: &Arc<AtomicUsize>,
) where
    S: pqvcs_hosted_store::HostedStateStore + Send + 'static,
{
    let (proof_a, trust_keys) = signed_proof_fixture(device_kp, agent_kp, 100, 200, 0x31);
    let proof_a_canon_dup = canonical_digest_duplicate(&proof_a);
    let (proof_b, _) = signed_proof_fixture(device_kp, agent_kp, 100, 200, 0x32);
    let wrong_device_kp = KeyPair::generate(Profile::Strict).unwrap();
    let (invalid_sig_proof, _) = signed_proof_fixture(&wrong_device_kp, agent_kp, 100, 200, 0x33);

    let wire_scope = wire(scope);
    let preview_bytes = preview(enroll_kp, scope).encode_vec().unwrap();
    let trust_refs: Vec<(&[u8], &[u8])> = trust_keys
        .iter()
        .map(|(a, k)| (a.as_slice(), k.as_slice()))
        .collect();

    assert_eq!(
        service
            .enroll_bootstrap("alice", b"enr-1".to_vec(), &preview_bytes, &["alice"])
            .unwrap()
            .outcome,
        "host-accepted"
    );
    assert_eq!(
        service
            .handle_authenticated(
                PeerRole::Client,
                "alice",
                HostedRequest {
                    scope: wire_scope.clone(),
                    operation: "review".to_owned(),
                    request_id: b"anc-1".to_vec(),
                    expected_revision: 0,
                    payload: payload::trust_anchors(&wire_scope, &trust_refs),
                },
            )
            .unwrap()
            .outcome,
        "host-accepted"
    );

    // Install tripwire verifier on read_state.queue: if sync_from_plane ever
    // calls ingest_proof / evaluate_verified on read_state, this panics.
    service
        .install_read_state_proof_verifier(scope, Arc::new(TripwireVerifier))
        .unwrap();

    // 1. New proof ingest: single verification pass only.
    single_calls.store(0, Ordering::SeqCst);
    batch_calls.store(0, Ordering::SeqCst);
    let resp_a = service
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"proof-a".to_vec(),
                expected_revision: 0,
                payload: payload::proof(&wire_scope, b"att-a", &proof_a, 150),
            },
        )
        .unwrap();
    assert_eq!(resp_a.outcome, "host-accepted");
    let (_, subject_a, dup_a, sup_a) = payload::ingest_result(&resp_a.result).unwrap();
    assert_eq!(dup_a, 0);
    assert!(sup_a.is_empty());
    let single_pass_sigs = single_calls.load(Ordering::SeqCst);
    let single_pass_batches = batch_calls.load(Ordering::SeqCst);
    assert!(single_pass_sigs > 0, "writer must verify signatures once");
    assert_eq!(
        single_pass_batches, 1,
        "accepted R_PROOF must run exactly one verification pass"
    );
    let (read_counts, plane_counts) = service.read_and_plane_queue_counts(scope).unwrap();
    assert_eq!(read_counts, plane_counts);
    assert_eq!(read_counts.subjects, 1);
    assert_eq!(read_counts.proof_groups, 1);
    assert_eq!(read_counts.proof_bytes_groups, 1);
    assert_eq!(read_counts.active_proof_lanes, 1);
    assert_eq!(read_counts.scope_subjects, 1);
    assert_eq!(read_counts.active_scope_subjects, 1);

    // 2. Exact-byte duplicate: 0 signature verifications, duplicate_count=1.
    single_calls.store(0, Ordering::SeqCst);
    batch_calls.store(0, Ordering::SeqCst);
    let resp_dup = service
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"proof-a-dup".to_vec(),
                expected_revision: 0,
                payload: payload::proof(&wire_scope, b"att-a-dup", &proof_a, 151),
            },
        )
        .unwrap();
    assert_eq!(resp_dup.outcome, "host-accepted");
    let (_, dup_subject, dup_count, _) = payload::ingest_result(&resp_dup.result).unwrap();
    assert_eq!(dup_subject, subject_a);
    assert_eq!(dup_count, 1);
    assert_eq!(single_calls.load(Ordering::SeqCst), 0);
    assert_eq!(batch_calls.load(Ordering::SeqCst), 0);
    let (read_counts, plane_counts) = service.read_and_plane_queue_counts(scope).unwrap();
    assert_eq!(read_counts, plane_counts);

    // 3. Canonical-digest duplicate: single verification pass, proof_bytes_groups=2 in both queues.
    single_calls.store(0, Ordering::SeqCst);
    batch_calls.store(0, Ordering::SeqCst);
    let resp_canon = service
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"proof-a-canon".to_vec(),
                expected_revision: 0,
                payload: payload::proof(&wire_scope, b"att-a-canon", &proof_a_canon_dup, 152),
            },
        )
        .unwrap();
    assert_eq!(resp_canon.outcome, "host-accepted");
    let (_, canon_subject, canon_count, _) = payload::ingest_result(&resp_canon.result).unwrap();
    assert_eq!(canon_subject, subject_a);
    assert_eq!(canon_count, 2);
    assert_eq!(single_calls.load(Ordering::SeqCst), single_pass_sigs);
    assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
    let (read_counts, plane_counts) = service.read_and_plane_queue_counts(scope).unwrap();
    assert_eq!(read_counts, plane_counts);
    assert_eq!(read_counts.subjects, 1);
    assert_eq!(read_counts.proof_groups, 1);
    assert_eq!(read_counts.proof_bytes_groups, 2);

    // 4. Lane-superseding proof: single verification pass, subject_a superseded.
    single_calls.store(0, Ordering::SeqCst);
    batch_calls.store(0, Ordering::SeqCst);
    let resp_b = service
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"proof-b".to_vec(),
                expected_revision: 0,
                payload: payload::proof(&wire_scope, b"att-b", &proof_b, 153),
            },
        )
        .unwrap();
    assert_eq!(resp_b.outcome, "host-accepted");
    let (_, subject_b, _, sup_b) = payload::ingest_result(&resp_b.result).unwrap();
    assert_ne!(subject_b, subject_a);
    assert_eq!(sup_b, vec![subject_a]);
    assert_eq!(single_calls.load(Ordering::SeqCst), single_pass_sigs);
    assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
    let (read_counts, plane_counts) = service.read_and_plane_queue_counts(scope).unwrap();
    assert_eq!(read_counts, plane_counts);
    assert_eq!(read_counts.subjects, 2);
    assert_eq!(read_counts.proof_groups, 2);
    assert_eq!(read_counts.proof_bytes_groups, 3);
    assert_eq!(read_counts.active_proof_lanes, 1);
    assert_eq!(read_counts.scope_subjects, 2);
    assert_eq!(read_counts.active_scope_subjects, 1);

    // 5. Invalid-signature proof: host-conflict, read snapshot unchanged.
    let resp_bad = service
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"proof-bad".to_vec(),
                expected_revision: 0,
                payload: payload::proof(&wire_scope, b"att-bad", &invalid_sig_proof, 154),
            },
        )
        .unwrap();
    assert_eq!(resp_bad.outcome, "host-conflict");
    let (after_bad_read, after_bad_plane) = service.read_and_plane_queue_counts(scope).unwrap();
    assert_eq!(after_bad_read, read_counts);
    assert_eq!(after_bad_plane, plane_counts);

    // 6. Stale active policy: both exact-byte duplicate and new proof return host-conflict.
    let (key_file, policy_release) = signed_policy_release(enroll_kp, scope, 0);
    assert_eq!(
        service
            .handle_authenticated(
                PeerRole::Client,
                "alice",
                HostedRequest {
                    scope: wire_scope.clone(),
                    operation: "policy-publish".to_owned(),
                    request_id: b"pol-1".to_vec(),
                    expected_revision: 0,
                    payload: payload::policy(&wire_scope, &key_file, &policy_release),
                },
            )
            .unwrap()
            .outcome,
        "host-accepted"
    );
    let resp_stale_dup = service
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "review".to_owned(),
                request_id: b"proof-stale-dup".to_vec(),
                expected_revision: 0,
                payload: payload::proof(&wire_scope, b"att-stale-dup", &proof_a, 155),
            },
        )
        .unwrap();
    assert_eq!(resp_stale_dup.outcome, "host-conflict");
    let (after_stale_read, after_stale_plane) = service.read_and_plane_queue_counts(scope).unwrap();
    assert_eq!(after_stale_read, read_counts);
    assert_eq!(after_stale_plane, plane_counts);
}

#[test]
fn non_transactional_r_proof_verifies_once_and_sync_from_plane_never_verifies() {
    let device_kp = KeyPair::generate(Profile::Strict).unwrap();
    let agent_kp = KeyPair::generate(Profile::Strict).unwrap();
    let enroll_kp = KeyPair::generate(Profile::Strict).unwrap();
    let (sample_proof, _) = signed_proof_fixture(&device_kp, &agent_kp, 100, 200, 0x30);
    let scope = scope_for_proof(&sample_proof);

    let (verifier, single_calls, batch_calls) = CountingVerifier::new();
    let store = InMemoryHostedStateStore::with_config(
        InMemoryStoreConfig::default().with_single_subject(true),
    );
    let service =
        ControlPlaneService::open_with_clock_and_verifier(store, || Ok(150), verifier).unwrap();
    run_single_verify_and_index_parity_suite(
        &service,
        &scope,
        &enroll_kp,
        &device_kp,
        &agent_kp,
        &single_calls,
        &batch_calls,
    );
}

fn tx_unavailable() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

type IntentMap =
    Arc<Mutex<BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, Option<FencedCommitReceipt>)>>>;

#[derive(Clone)]
struct MinimalTxStore {
    intents: IntentMap,
    state_store: InMemoryHostedStateStore,
}

impl Default for MinimalTxStore {
    fn default() -> Self {
        Self {
            intents: Arc::new(Mutex::new(BTreeMap::new())),
            state_store: InMemoryHostedStateStore::with_config(
                InMemoryStoreConfig::default()
                    .with_single_subject(true)
                    .with_audit_recording(true)
                    .with_append_journal_failure(FailureMode::Always(unavailable_error()))
                    .with_reserve_pending_failure(FailureMode::Always(unavailable_error()))
                    .with_complete_pending_failure(FailureMode::Always(unavailable_error())),
            ),
        }
    }
}

impl HostedAuditReplay for MinimalTxStore {
    fn read_audit_payloads(&self, _subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
        Ok(self.state_store.all_audit_payloads())
    }
}

delegate_hosted_state_store!(MinimalTxStore, state_store);

impl FencedTransactionStore for MinimalTxStore {
    fn resolve_operation(
        &self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        let intents = self.intents.lock().map_err(|_| tx_unavailable())?;
        let Some((intent, receipt)) = intents.get(&(operation.to_vec(), request_id.to_vec()))
        else {
            return Ok(FencedResolution::Absent);
        };
        Ok(match receipt {
            Some(receipt) => FencedResolution::Committed {
                intent: intent.clone(),
                receipt: Box::new(receipt.clone()),
            },
            None => FencedResolution::Pending {
                intent: intent.clone(),
                reservation_fence: 1,
            },
        })
    }

    fn reserve_operation(
        &self,
        intent: &OperationIntent,
        commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        let mut intents = self.intents.lock().map_err(|_| tx_unavailable())?;
        let key = (intent.operation.clone(), intent.request_id.clone());
        if let Some((existing, _)) = intents.get(&key) {
            return if existing == intent {
                Ok(())
            } else {
                Err(StorageFailure::AlreadyExists)
            };
        }
        let (actual_rev, actual_fence) = self
            .state_store
            .state(b"")
            .map_or((0, 0), |s| (s.revision, s.fence.get()));
        if actual_rev != commit.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: actual_rev,
            });
        }
        if actual_fence != commit.expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: commit.expected_fence.get(),
                actual: actual_fence,
            });
        }
        intents.insert(key, (intent.clone(), None));
        Ok(())
    }

    fn write_no_replace(
        &self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure> {
        crate::support::test_store::stub_write_no_replace(path, bytes)
    }

    fn delete_no_replace(
        &self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        crate::support::test_store::stub_delete_no_replace(path, generation, fence)
    }

    fn commit_operation(
        &self,
        intent: &OperationIntent,
        _objects: &[ImmutableObject],
        commit: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        let mut intents = self.intents.lock().map_err(|_| tx_unavailable())?;
        let key = (intent.operation.clone(), intent.request_id.clone());
        match intents.get(&key) {
            Some((existing, None)) if existing == intent => {}
            _ => return Err(StorageFailure::AlreadyExists),
        }
        let revision = commit.expected_revision + 1;
        let fence = commit.expected_fence.get() + 1;
        self.state_store.set_state(
            b"",
            Some(StateSnapshot {
                revision,
                fence: FenceToken::new(fence),
                bytes: commit.state.clone(),
            }),
        );
        if let Some(entry) = &commit.journal_entry {
            self.state_store
                .insert_journal_entry(b"", revision, entry.clone());
        }
        self.state_store.push_audit(b"", commit.audit.clone());
        let receipt = FencedCommitReceipt {
            revision,
            fence: FenceToken::new(fence),
            result: commit.result.clone(),
            state_digest: pqvcs_server_proofs_change::change_proof::sha384(&commit.state),
            audit_digest: pqvcs_server_proofs_change::change_proof::sha384(&commit.audit),
            outbox_digest: pqvcs_server_proofs_change::change_proof::sha384(b"outbox"),
            quota_digest: pqvcs_server_proofs_change::change_proof::sha384(b"quota"),
            effect_digest: pqvcs_server_proofs_change::change_proof::sha384(
                &[&commit.state[..], &commit.result[..], &commit.audit[..]].concat(),
            ),
        };
        intents.insert(key, (intent.clone(), Some(receipt.clone())));
        Ok(receipt)
    }

    fn abort_pending_operation(
        &self,
        operation: &[u8],
        request_id: &[u8],
        reservation_fence: u64,
    ) -> Result<(), StorageFailure> {
        let mut intents = self.intents.lock().map_err(|_| tx_unavailable())?;
        let key = (operation.to_vec(), request_id.to_vec());
        if reservation_fence == 1 && matches!(intents.get(&key), Some((_, None))) {
            intents.remove(&key);
        }
        Ok(())
    }
}

struct AlwaysCovered;

impl TransactionCoverage for AlwaysCovered {
    fn covers_commit(&self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(true)
    }
}

#[test]
fn transactional_r_proof_verifies_once_and_sync_from_plane_never_verifies() {
    let device_kp = KeyPair::generate(Profile::Strict).unwrap();
    let agent_kp = KeyPair::generate(Profile::Strict).unwrap();
    let enroll_kp = KeyPair::generate(Profile::Strict).unwrap();
    let (sample_proof, _) = signed_proof_fixture(&device_kp, &agent_kp, 100, 200, 0x35);
    let scope = scope_for_proof(&sample_proof);

    let (verifier, single_calls, batch_calls) = CountingVerifier::new();
    let store = MinimalTxStore::default();
    let service =
        ControlPlaneService::open_with_clock_and_verifier(store.clone(), || Ok(150), verifier)
            .unwrap();
    service
        .install_transaction_coordinator(
            store,
            AlwaysCovered,
            ControlPlaneOperationsAudit::new([7; 48], 1_000).unwrap(),
        )
        .unwrap();
    run_single_verify_and_index_parity_suite(
        &service,
        &scope,
        &enroll_kp,
        &device_kp,
        &agent_kp,
        &single_calls,
        &batch_calls,
    );
}
