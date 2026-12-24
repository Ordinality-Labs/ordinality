use super::*;

pub(super) struct CountingKeyCustody {
    pub(super) inner: ScopedRecoveryKeyCustody,
    pub(super) decrypt_calls: Arc<std::sync::atomic::AtomicU64>,
}

impl RecoveryKeyCustody for CountingKeyCustody {
    fn active_key_version(
        &self,
        scope: &[u8; 48],
    ) -> Result<u64, pqvcs_hosted_store::recovery::RecoveryError> {
        self.inner.active_key_version(scope)
    }
    fn key_available(&self, scope: &[u8; 48], key_version: u64) -> bool {
        self.inner.key_available(scope, key_version)
    }
    fn encrypt(
        &self,
        scope: &[u8; 48],
        key_version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        self.inner.encrypt(scope, key_version, aad, plaintext)
    }
    fn decrypt(
        &self,
        scope: &[u8; 48],
        key_version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        self.decrypt_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.decrypt(scope, key_version, aad, ciphertext)
    }
    fn rotate_key(
        &self,
        scope: &[u8; 48],
        previous_version: u64,
        new_version: u64,
    ) -> Result<WrappedRecoveryKey, pqvcs_hosted_store::recovery::RecoveryError> {
        self.inner.rotate_key(scope, previous_version, new_version)
    }
}

#[derive(Default)]
pub(super) struct StrictFencedTxState {
    pub(super) fence_seq: u64,
    pub(super) state: BTreeMap<Vec<u8>, (u64, u64, Vec<u8>)>,
    pub(super) pending: BTreeMap<(Vec<u8>, Vec<u8>), OperationIntent>,
    pub(super) committed: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, FencedCommitReceipt)>,
    pub(super) commits: u64,
}

#[derive(Clone, Default)]
pub(super) struct StrictFencedTxStore {
    pub(super) inner: Arc<Mutex<StrictFencedTxState>>,
}

impl StrictFencedTxStore {
    pub(super) fn load_coordinates(&self, subject: &[u8]) -> DurableCoordinates {
        let guard = self.inner.lock().expect("strict tx lock");
        guard
            .state
            .get(subject)
            .map(|(revision, fence, _)| DurableCoordinates {
                revision: *revision,
                fence: *fence,
            })
            .unwrap_or_default()
    }

    pub(super) fn commits(&self) -> u64 {
        self.inner.lock().expect("strict tx lock").commits
    }
}

impl FencedTransactionStore for StrictFencedTxStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        let guard = self.inner.lock().expect("strict tx lock");
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some((intent, receipt)) = guard.committed.get(&key) {
            return Ok(FencedResolution::Committed {
                intent: intent.clone(),
                receipt: Box::new(receipt.clone()),
            });
        }
        if let Some(intent) = guard.pending.get(&key) {
            return Ok(FencedResolution::Pending {
                intent: intent.clone(),
                reservation_fence: guard.fence_seq,
            });
        }
        Ok(FencedResolution::Absent)
    }

    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        let mut guard = self.inner.lock().expect("strict tx lock");
        let (current_rev, current_fence) = guard
            .state
            .get(&intent.subject)
            .map(|(rev, fence, _)| (*rev, *fence))
            .unwrap_or((0, 0));
        if current_rev != commit.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: current_rev,
            });
        }
        if current_fence != commit.expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: commit.expected_fence.get(),
                actual: current_fence,
            });
        }
        let key = (intent.operation.clone(), intent.request_id.clone());
        if let Some(existing) = guard.pending.get(&key) {
            if existing != intent {
                return Err(StorageFailure::Corrupted);
            }
        } else {
            guard.pending.insert(key, intent.clone());
        }
        guard.fence_seq = guard
            .fence_seq
            .checked_add(1)
            .ok_or(StorageFailure::Corrupted)?;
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
        let mut guard = self.inner.lock().expect("strict tx lock");
        let (current_rev, current_fence) = guard
            .state
            .get(&intent.subject)
            .map(|(rev, fence, _)| (*rev, *fence))
            .unwrap_or((0, 0));
        if current_rev != commit.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: current_rev,
            });
        }
        if current_fence != commit.expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: commit.expected_fence.get(),
                actual: current_fence,
            });
        }
        guard.fence_seq = guard
            .fence_seq
            .checked_add(1)
            .ok_or(StorageFailure::Corrupted)?;
        let next_rev = current_rev + 1;
        let next_fence = guard.fence_seq;
        guard.state.insert(
            intent.subject.clone(),
            (next_rev, next_fence, commit.state.clone()),
        );
        guard.commits += 1;
        let receipt = FencedCommitReceipt {
            revision: next_rev,
            fence: FenceToken::new(next_fence),
            result: commit.result.clone(),
            state_digest: sha384(&commit.state),
            audit_digest: sha384(&commit.audit),
            outbox_digest: [0; 48],
            quota_digest: [0; 48],
            effect_digest: sha384(&commit.state),
        };
        let key = (intent.operation.clone(), intent.request_id.clone());
        guard.pending.remove(&key);
        guard
            .committed
            .insert(key, (intent.clone(), receipt.clone()));
        Ok(receipt)
    }
}

#[derive(Default)]
pub(super) struct DurableTestAuditState {
    pub(super) payloads: Vec<Vec<u8>>,
    pub(super) fail_next: bool,
}

#[derive(Clone, Default)]
pub(super) struct DurableTestAuditCommitter {
    pub(super) inner: Arc<Mutex<DurableTestAuditState>>,
}

impl DurableTestAuditCommitter {
    pub(super) fn inject_failure(&self) {
        self.inner.lock().expect("audit lock").fail_next = true;
    }

    pub(super) fn payloads(&self) -> Vec<Vec<u8>> {
        self.inner.lock().expect("audit lock").payloads.clone()
    }
}

impl AuditAtomicCommitter for DurableTestAuditCommitter {
    fn commit_mutation_with_audit(
        &mut self,
        _mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        let mut guard = self.inner.lock().expect("audit lock");
        if guard.fail_next {
            guard.fail_next = false;
            return Err(HostedOperationsError::AuditUnavailable);
        }
        guard.payloads.push(audit_event.payload().to_vec());
        Ok(AuditCommitReceipt {
            commit_sequence: guard.payloads.len() as u64,
        })
    }
}

pub(super) type RecordedWrites = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

pub(super) struct RecordingLifecycleHandler {
    pub(super) writes: RecordedWrites,
}

impl ServiceHandler for RecordingLifecycleHandler {
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.writes
            .lock()
            .expect("writes lock")
            .push((request.operation, request.request_id.clone()));
        Ok(HostedResponse {
            request_id: request.request_id,
            outcome: "host-accepted".to_owned(),
            result: b"lifecycle-ok".to_vec(),
        })
    }
}

pub(super) fn lifecycle_request(
    wire: WireScope,
    operation: &str,
    request_id: &[u8],
) -> HostedRequest {
    HostedRequest {
        request_id: request_id.to_vec(),
        scope: wire,
        operation: operation.to_owned(),
        expected_revision: 0,
        payload: format!(
            "payload-{operation}-{}",
            String::from_utf8_lossy(request_id)
        )
        .into_bytes(),
    }
}

pub(super) fn make_lifecycle_gate(
    writes: RecordedWrites,
    scope_digest: [u8; 48],
    audit_committer: DurableTestAuditCommitter,
    tx_store: StrictFencedTxStore,
) -> ProductionMutationGate<
    RecordingLifecycleHandler,
    DurableTestAuditCommitter,
    NullSink,
    StrictFencedTxStore,
    AcceptCoverage,
> {
    let replayed =
        decode_audit_payloads(&audit_committer.payloads()).expect("decode durable audit rows");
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
    let mut operations = ServiceOperationsAdapter::new(
        audit_committer,
        Some(NullSink),
        Default::default(),
        OnCallSchedule::new(slots).expect("schedule"),
    )
    .expect("operations");
    operations
        .replay_audit_events(scope_digest, &replayed)
        .expect("replay durable audit rows");
    let coords = tx_store.load_coordinates(MUTATION_GATE_SUBJECT);
    let coordinator = TransactionCoordinator::new(tx_store, AcceptCoverage);
    let recovery = RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
    ProductionMutationGate::with_coordinates(
        RecordingLifecycleHandler { writes },
        scope_digest,
        1000,
        operations,
        test_bindings(),
        recovery,
        Some(coordinator),
        coords,
    )
}

pub(super) type PendingEntry = ([u8; 48], Option<Vec<u8>>);

#[derive(Default)]
pub(super) struct MemStateStore {
    pub(super) snapshots: BTreeMap<Vec<u8>, pqvcs_hosted_store::StateSnapshot>,
    pub(super) journals: BTreeMap<Vec<u8>, Vec<pqvcs_hosted_store::JournalEntry>>,
    pub(super) pending: BTreeMap<(Vec<u8>, Vec<u8>), PendingEntry>,
}

impl HostedStateStore for MemStateStore {
    fn load(
        &mut self,
        subject: &[u8],
    ) -> Result<Option<pqvcs_hosted_store::StateSnapshot>, StorageFailure> {
        Ok(self.snapshots.get(subject).cloned())
    }

    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<pqvcs_hosted_store::StateCommit, StorageFailure> {
        let current = self.snapshots.get(subject);
        let actual_revision = current.map_or(0, |s| s.revision);
        let actual_fence = current.map_or(0, |s| s.fence.get());
        if actual_revision != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: actual_fence,
            });
        }
        let revision = expected_revision + 1;
        self.snapshots.insert(
            subject.to_vec(),
            pqvcs_hosted_store::StateSnapshot {
                bytes: state.to_vec(),
                revision,
                fence: next_fence,
            },
        );
        Ok(pqvcs_hosted_store::StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn load_journal(
        &mut self,
        subject: &[u8],
    ) -> Result<Option<pqvcs_hosted_store::JournalSnapshot>, StorageFailure> {
        Ok(self
            .snapshots
            .get(subject)
            .cloned()
            .map(|head| pqvcs_hosted_store::JournalSnapshot {
                head,
                entries: self.journals.get(subject).cloned().unwrap_or_default(),
            }))
    }

    fn append_journal(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        head: &[u8],
        event: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<pqvcs_hosted_store::StateCommit, StorageFailure> {
        let current = self.snapshots.get(subject);
        let actual_revision = current.map_or(0, |s| s.revision);
        let actual_fence = current.map_or(0, |s| s.fence.get());
        if actual_revision != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: actual_fence,
            });
        }
        let revision = expected_revision + 1;
        self.snapshots.insert(
            subject.to_vec(),
            pqvcs_hosted_store::StateSnapshot {
                bytes: head.to_vec(),
                revision,
                fence: next_fence,
            },
        );
        self.journals
            .entry(subject.to_vec())
            .or_default()
            .push(pqvcs_hosted_store::JournalEntry {
                sequence: revision,
                payload: event.to_vec(),
            });
        Ok(pqvcs_hosted_store::StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        _subject: &[u8],
        request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some((existing, _)) = self.pending.get(&key) {
            return if *existing == request_digest {
                Ok(())
            } else {
                Err(StorageFailure::AlreadyExists)
            };
        }
        self.pending.insert(key, (request_digest, None));
        Ok(())
    }

    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        let Some((existing, _)) = self.pending.get(&key) else {
            return Err(StorageFailure::NotFound);
        };
        if *existing != request_digest {
            return Err(StorageFailure::Corrupted);
        }
        self.pending
            .insert(key, (request_digest, Some(result.to_vec())));
        Ok(())
    }

    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<pqvcs_hosted_store::PendingResolution, StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        match self.pending.get(&key) {
            None => Ok(pqvcs_hosted_store::PendingResolution::Absent),
            Some((digest, None)) => Ok(pqvcs_hosted_store::PendingResolution::Pending {
                request_digest: *digest,
            }),
            Some((digest, Some(result))) => Ok(pqvcs_hosted_store::PendingResolution::Completed {
                request_digest: *digest,
                result: result.clone(),
            }),
        }
    }
}

pub(super) fn make_scope(
    team: u8,
    repo: u8,
    format_version: u64,
    target: &str,
) -> (WireScope, CoreScope) {
    let ws = WireScope::new([team; 16], [repo; 16], [3; 16], [4; 16], target).unwrap();
    let cs = CoreScope::new(
        [team; 16],
        HostedRepositoryIdentity::new(
            [repo; 16],
            format_version,
            b"sha384".to_vec(),
            b"strict".to_vec(),
        )
        .unwrap(),
        [3; 16],
        [4; 16],
        target.as_bytes().to_vec(),
    )
    .unwrap();
    (ws, cs)
}

pub(super) fn fixture_inputs(scope: &CoreScope) -> SignedRevisionInputs {
    use pqvcs_server_ops::hosted_terms::{
        ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition, RolloutAuthority,
        TenantConsent,
    };
    use pqvcs_wire::hosted_enrollment::EvidenceClass;

    let terms = ExternalTermsV1 {
        tenant_id: [0xAA; 16],
        environment: b"production".to_vec(),
        cohort: b"fixture-cohort".to_vec(),
        scope: scope.clone(),
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 10,
        effective_end_ms: 10_000,
        allowed_data_classes: BTreeSet::from([EvidenceClass::EnrollmentMetadata]),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"local-fixture".to_vec()],
        custodians: vec![b"custody-a".to_vec(), b"custody-b".to_vec()],
        key_policy: b"separate scoped keys".to_vec(),
        backup_policy: b"independent backup custody".to_vec(),
        operator_independence: b"verified failure domains".to_vec(),
        limits: b"bounded".to_vec(),
        abuse_rules: b"stop on abuse".to_vec(),
        retention_ms: 100,
        cancellation_export_ms: 50,
        purge_lag_ms: 10,
        backup_deadline_ms: 20,
        permitted_residual_markers: vec![b"deletion-marker".to_vec()],
        recovery_targets: vec![b"rpo-zero".to_vec()],
        incident_owner: b"owner".to_vec(),
        incident_contact: b"contact".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"review".to_vec(),
        permitted_claims: b"claims".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    };
    let terms_digest = terms.digest().unwrap();
    let sig = |seed: u8| G1Signature {
        signer_identity: vec![seed],
        signer_key_id: [seed; 48],
        signed_terms_digest: terms_digest,
        signature: vec![seed; 4],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    };
    let approval = ExternalApprovalV1 {
        tenant_id: terms.tenant_id,
        revision: terms.revision,
        terms_digest,
        founder: sig(1),
        operations: sig(2),
        legal: sig(3),
        tenant_consent: TenantConsent {
            tenant_id: terms.tenant_id,
            revision: terms.revision,
            accepted_at_ms: 11,
            accepted_terms_digest: terms_digest,
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![4],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: terms.cohort.clone(),
            terms_digest,
            build_digest: [0xBB; 48],
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 10,
        expires_at_ms: 10_000,
        revoked_at_ms: None,
    };
    SignedRevisionInputs::decode(
        &terms.encode_vec().unwrap(),
        &approval.encode_vec().unwrap(),
    )
    .unwrap()
}
