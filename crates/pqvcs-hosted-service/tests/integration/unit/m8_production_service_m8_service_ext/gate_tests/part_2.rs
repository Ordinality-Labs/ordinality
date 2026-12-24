use super::*;

#[test]
fn sev1_write_freeze_blocks_inline_enroll_and_audit_checkpoint_verifies_across_reopen() {
    use pqvcs_hosted_service::payload;
    use pqvcs_hosted_store::{HostedAuditReplay, PendingResolution, StateCommit, StateSnapshot};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{HostedPolicyRelease, SignedRecord, StoredRecord};
    use pqvcs_server_ops::hosted_incident::{IncidentTrigger, RecoveryApproval};
    use pqvcs_server_ops::hosted_operations::AuditCheckpoint;
    use pqvcs_server_proofs::change_proof::canonical_policy_digest;
    use pqvcs_wire::hosted_enrollment::{
        EvidenceClass, HostedGrant, RetentionTerms, TransferChoices, TransferKind,
    };

    type IntentKey = (Vec<u8>, Vec<u8>);
    type IntentEntry = (OperationIntent, Option<FencedCommitReceipt>);

    #[derive(Default)]
    struct InMemCpState {
        state: Option<(u64, u64, Vec<u8>)>,
        journal: BTreeMap<u64, Vec<u8>>,
        intents: BTreeMap<IntentKey, IntentEntry>,
        audits: Vec<Vec<u8>>,
        commits: usize,
    }

    #[derive(Clone, Default)]
    struct InMemCpStore(Arc<Mutex<InMemCpState>>);

    impl InMemCpStore {
        fn commits(&self) -> usize {
            self.0.lock().unwrap().commits
        }
        fn audits(&self) -> usize {
            self.0.lock().unwrap().audits.len()
        }
    }

    impl HostedStateStore for InMemCpStore {
        fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .state
                .as_ref()
                .map(|(revision, fence, bytes)| StateSnapshot {
                    revision: *revision,
                    fence: FenceToken::new(*fence),
                    bytes: bytes.clone(),
                }))
        }
        fn commit(
            &mut self,
            _subject: &[u8],
            _expected_revision: u64,
            _expected_fence: FenceToken,
            _next_fence: FenceToken,
            _bytes: &[u8],
            _audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<StateCommit, StorageFailure> {
            Err(StorageFailure::PermissionDenied)
        }
        fn load_journal(
            &mut self,
            subject: &[u8],
        ) -> Result<Option<pqvcs_hosted_store::JournalSnapshot>, StorageFailure> {
            let entries = self
                .0
                .lock()
                .unwrap()
                .journal
                .iter()
                .map(|(sequence, payload)| pqvcs_hosted_store::JournalEntry {
                    sequence: *sequence,
                    payload: payload.clone(),
                })
                .collect();
            Ok(self
                .load(subject)?
                .map(|head| pqvcs_hosted_store::JournalSnapshot { head, entries }))
        }
        fn append_journal(
            &mut self,
            _subject: &[u8],
            _expected_revision: u64,
            _expected_fence: FenceToken,
            _next_fence: FenceToken,
            _head: &[u8],
            _event: &[u8],
            _audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<StateCommit, StorageFailure> {
            Err(StorageFailure::PermissionDenied)
        }
        fn resolve(
            &mut self,
            _operation: &[u8],
            _request_id: &[u8],
        ) -> Result<PendingResolution, StorageFailure> {
            Ok(PendingResolution::Absent)
        }
        fn reserve_pending(
            &mut self,
            _operation: &[u8],
            _request_id: &[u8],
            _subject: &[u8],
            _request_digest: [u8; 48],
        ) -> Result<(), StorageFailure> {
            Err(StorageFailure::PermissionDenied)
        }
        fn complete_pending(
            &mut self,
            _operation: &[u8],
            _request_id: &[u8],
            _request_digest: [u8; 48],
            _result: &[u8],
            _audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<(), StorageFailure> {
            Err(StorageFailure::PermissionDenied)
        }
    }

    impl HostedAuditReplay for InMemCpStore {
        fn read_audit_payloads(&mut self, _subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
            Ok(self.0.lock().unwrap().audits.clone())
        }
    }

    impl FencedTransactionStore for InMemCpStore {
        fn resolve_operation(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
        ) -> Result<pqvcs_hosted_store::transaction::FencedResolution, StorageFailure> {
            let inner = self.0.lock().unwrap();
            match inner
                .intents
                .get(&(operation.to_vec(), request_id.to_vec()))
            {
                None => Ok(pqvcs_hosted_store::transaction::FencedResolution::Absent),
                Some((intent, None)) => {
                    Ok(pqvcs_hosted_store::transaction::FencedResolution::Pending {
                        intent: intent.clone(),
                        reservation_fence: 0,
                    })
                }
                Some((intent, Some(receipt))) => Ok(
                    pqvcs_hosted_store::transaction::FencedResolution::Committed {
                        intent: intent.clone(),
                        receipt: Box::new(receipt.clone()),
                    },
                ),
            }
        }
        fn reserve_operation(
            &mut self,
            intent: &OperationIntent,
            _commit: &CommitInput,
        ) -> Result<(), StorageFailure> {
            let mut inner = self.0.lock().unwrap();
            inner.intents.insert(
                (intent.operation.clone(), intent.request_id.clone()),
                (intent.clone(), None),
            );
            Ok(())
        }
        fn write_no_replace(
            &mut self,
            _path: &pqvcs_server_foundation::storage::StoragePath,
            bytes: &[u8],
        ) -> Result<pqvcs_hosted_store::transaction::ImmutableWriteReceipt, StorageFailure>
        {
            Ok(pqvcs_hosted_store::transaction::ImmutableWriteReceipt {
                generation: 1,
                fence: FenceToken::new(1),
                digest: sha384(bytes),
                existed: false,
            })
        }
        fn delete_no_replace(
            &mut self,
            _path: &pqvcs_server_foundation::storage::StoragePath,
            _expected_generation: u64,
            _expected_fence: FenceToken,
        ) -> Result<(), StorageFailure> {
            Ok(())
        }
        fn commit_operation(
            &mut self,
            intent: &OperationIntent,
            _objects: &[pqvcs_hosted_store::transaction::ImmutableObject],
            commit: &CommitInput,
        ) -> Result<FencedCommitReceipt, StorageFailure> {
            let mut inner = self.0.lock().unwrap();
            let revision = commit.expected_revision + 1;
            let fence = commit.expected_fence.get() + 1;
            inner.state = Some((revision, fence, commit.state.clone()));
            for (idx, legacy_entry) in commit.journal_backfill.iter().enumerate() {
                inner.journal.insert((idx as u64) + 1, legacy_entry.clone());
            }
            if let Some(entry) = &commit.journal_entry {
                inner.journal.insert(revision, entry.clone());
            }
            inner.audits.push(commit.audit.clone());
            inner.commits += 1;
            let receipt = FencedCommitReceipt {
                revision,
                fence: FenceToken::new(fence),
                result: commit.result.clone(),
                state_digest: sha384(&commit.state),
                audit_digest: sha384(&commit.audit),
                outbox_digest: sha384(b"outbox"),
                quota_digest: sha384(b"quota"),
                effect_digest: sha384(
                    &[&commit.state[..], &commit.result[..], &commit.audit[..]].concat(),
                ),
            };
            inner.intents.insert(
                (intent.operation.clone(), intent.request_id.clone()),
                (intent.clone(), Some(receipt.clone())),
            );
            Ok(receipt)
        }
    }

    struct ArcControlPlane(Arc<ControlPlaneService<InMemCpStore>>);
    impl ServiceHandler for ArcControlPlane {
        fn handle(
            &self,
            role: PeerRole,
            request: HostedRequest,
        ) -> Result<HostedResponse, TransportError> {
            self.0.handle(role, request)
        }
        fn handle_authenticated(
            &self,
            role: PeerRole,
            identity: &str,
            request: HostedRequest,
        ) -> Result<HostedResponse, TransportError> {
            self.0.handle_authenticated(role, identity, request)
        }
    }

    let core_scope = CoreScope::new(
        [1; 16],
        HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            Profile::Strict.id().to_vec(),
        )
        .unwrap(),
        [3; 16],
        [4; 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap();
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let scope_digest = hosted_scope_digest(&core_scope).expect("scope digest");
    let configured_scopes = BTreeMap::from([(wire.clone(), core_scope.clone())]);

    let key = KeyPair::generate(Profile::Strict).unwrap();
    let transfers = TransferChoices::none()
        .with(TransferKind::PolicyDistribution)
        .with(TransferKind::ReviewSharing);
    let preview = EnrollmentPreview::new(
        core_scope.clone(),
        *key.key_id().as_bytes(),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::Reviewer,
        ]),
        transfers,
        BTreeSet::from([
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
        ]),
        RetentionTerms {
            retention_ms: 30_000,
            cancellation_export_ms: 5_000,
        },
        [5; 48],
    )
    .unwrap()
    .encode_vec()
    .unwrap();
    let policy_bytes = b"sev1-policy-0".to_vec();
    let policy_digest = canonical_policy_digest(&policy_bytes);
    let policy_record = HostedPolicyRelease {
        team_id: core_scope.team_id.to_vec(),
        repository: core_scope.repository.repository_id.to_vec(),
        branch_or_target: core_scope.target.clone(),
        policy_id: vec![8; 48],
        epoch: 0,
        version: 0,
        policy_digest: policy_digest.to_vec(),
        predecessor_policy_digest: Vec::new(),
        policy_bytes,
    };
    let signed_policy = SignedRecord::sign(&policy_record, &key, Profile::Strict).unwrap();
    let policy_release = StoredRecord::from_signed(&signed_policy).encode().unwrap();
    let key_file = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .unwrap();
    let policy_req = HostedRequest {
        scope: wire.clone(),
        operation: "policy-publish".to_owned(),
        request_id: b"req-sev1-policy".to_vec(),
        expected_revision: 0,
        payload: payload::policy(&wire, &key_file, &policy_release),
    };

    let store = InMemCpStore::default();
    let control_plane = Arc::new(ControlPlaneService::open(store.clone()).unwrap());
    control_plane
        .install_transaction_coordinator(
            store.clone(),
            AcceptCoverage,
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).expect("audit binding"),
        )
        .unwrap();
    let bootstrap_resp = control_plane
        .enroll_bootstrap(
            "alice",
            b"req-sev1-bootstrap".to_vec(),
            &preview,
            &["alice"],
        )
        .expect("bootstrap enroll");
    assert_eq!(bootstrap_resp.outcome, "host-accepted");
    assert_eq!(store.commits(), 1);
    assert_eq!(store.audits(), 1);

    let (mut ops, outer_audit_commits) = test_ops_and_committer();
    let incident_digest = [0x44; 48];
    let plan_digest = [0x55; 48];
    ops.route_incident(
        IncidentTrigger::RollbackEvidence,
        incident_digest,
        scope_digest,
        1_000,
    )
    .expect("route SEV1 write freeze");

    let cp_source = Arc::clone(&control_plane);
    let gate = ProductionMutationGate::new(
        ArcControlPlane(Arc::clone(&control_plane)),
        scope_digest,
        1_500,
        ops,
        test_bindings(),
        RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).unwrap(),
        Some(TransactionCoordinator::new(
            MemTxStore::default(),
            AcceptCoverage,
        )),
    )
    .with_configured_scopes(&configured_scopes)
    .unwrap()
    .with_audit_source(Arc::new(move || cp_source.audit_chains()))
    .unwrap();

    // 1. Active SEV1 write freeze must refuse inline policy-publish before any durable commit.
    let frozen_err = gate
        .handle_authenticated(PeerRole::Client, "alice", policy_req.clone())
        .expect_err("SEV1 write freeze must refuse inline policy-publish");
    assert!(
        frozen_err.to_string().contains("ERR_M8_WRITE_FROZEN"),
        "unexpected error: {frozen_err}"
    );
    assert_eq!(store.commits(), 1, "frozen mutation must not commit state");
    assert_eq!(store.audits(), 1, "frozen mutation must not commit audit");

    // 2. Lift write freeze with dual approval, then publish policy and capture AuditCheckpoint.
    let approvals = [
        RecoveryApproval {
            incident_digest,
            scope_digest,
            recovery_plan_digest: plan_digest,
            actor_alias: [0x11; 16],
            role: IncidentRole::RecoveryOwner,
            approval_digest: [0x21; 48],
            not_before_ms: 1_000,
            approved_at_ms: 1_100,
            expires_at_ms: 5_000,
            revoked: false,
        },
        RecoveryApproval {
            incident_digest,
            scope_digest,
            recovery_plan_digest: plan_digest,
            actor_alias: [0x12; 16],
            role: IncidentRole::SecurityCustodyOwner,
            approval_digest: [0x22; 48],
            not_before_ms: 1_000,
            approved_at_ms: 1_100,
            expires_at_ms: 5_000,
            revoked: false,
        },
    ];
    gate.operations
        .lock()
        .unwrap()
        .lift_write_freeze_with_dual_approval(
            &approvals,
            incident_digest,
            scope_digest,
            plan_digest,
            1_200,
        )
        .expect("lift SEV1 write freeze");

    let accepted = gate
        .handle_authenticated(PeerRole::Client, "alice", policy_req)
        .expect("policy-publish after freeze lift");
    assert_eq!(accepted.outcome, "host-accepted");
    assert_eq!(store.commits(), 2);
    assert_eq!(store.audits(), 2);
    assert_eq!(outer_audit_commits.commits(), 0);

    let checkpoint = gate
        .operations
        .lock()
        .unwrap()
        .audit_checkpoint(scope_digest, 2_000)
        .expect("capture independent AuditCheckpoint after inline mutation");
    assert_eq!(checkpoint.scope_digest(), &scope_digest);
    assert_eq!(checkpoint.event_count(), 2);

    drop(gate);
    drop(control_plane);

    // 3. Reopen service and verify AuditCheckpoint passes and tampered checkpoint fails.
    let reopened_cp = Arc::new(ControlPlaneService::open(store.clone()).unwrap());
    reopened_cp
        .install_transaction_coordinator(
            store,
            AcceptCoverage,
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).expect("audit binding"),
        )
        .unwrap();
    let reopened_source = Arc::clone(&reopened_cp);
    let reopened_gate = ProductionMutationGate::new(
        ArcControlPlane(Arc::clone(&reopened_cp)),
        scope_digest,
        1_500,
        test_ops(),
        test_bindings(),
        RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).unwrap(),
        Some(TransactionCoordinator::new(
            MemTxStore::default(),
            AcceptCoverage,
        )),
    )
    .with_configured_scopes(&configured_scopes)
    .unwrap()
    .with_audit_source(Arc::new(move || reopened_source.audit_chains()))
    .unwrap();

    reopened_gate
        .operations
        .lock()
        .unwrap()
        .verify_independent_audit_checkpoint(&checkpoint)
        .expect("reopened ServiceOperationsAdapter must verify AuditCheckpoint");

    let mut tampered_bytes = checkpoint.payload().to_vec();
    let head_flip_index = tampered_bytes.len() - 17;
    tampered_bytes[head_flip_index] ^= 0xFF;
    let tampered = AuditCheckpoint::decode(&tampered_bytes)
        .expect("tampered checkpoint must decode structurally");
    assert_ne!(tampered.head_digest(), checkpoint.head_digest());
    assert!(
        reopened_gate
            .operations
            .lock()
            .unwrap()
            .verify_independent_audit_checkpoint(&tampered)
            .is_err(),
        "tampered AuditCheckpoint must fail verification"
    );
}

#[test]
fn lifecycle_audit_fencing_rollback_and_restart_replay() {
    let scope_digest = [9u8; 48];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let writes = Arc::new(Mutex::new(Vec::new()));
    let audit_committer = DurableTestAuditCommitter::default();
    let tx_store = StrictFencedTxStore::default();

    let gate = make_lifecycle_gate(
        Arc::clone(&writes),
        scope_digest,
        audit_committer.clone(),
        tx_store.clone(),
    );

    // 1st and 2nd "archive" writes succeed even though fence_seq
    // advances on both reserve and commit (fences 1->2, 3->4).
    let r1 = gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire.clone(), "archive", b"req-arch-1"),
        )
        .expect("1st archive must succeed");
    assert_eq!(r1.outcome, "host-accepted");
    assert_eq!(
        tx_store.load_coordinates(MUTATION_GATE_SUBJECT),
        DurableCoordinates {
            revision: 1,
            fence: 2
        }
    );

    let r2 = gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire.clone(), "archive", b"req-arch-2"),
        )
        .expect("2nd archive must succeed with monotonic reserve+commit fences");
    assert_eq!(r2.outcome, "host-accepted");
    assert_eq!(
        tx_store.load_coordinates(MUTATION_GATE_SUBJECT),
        DurableCoordinates {
            revision: 2,
            fence: 4
        }
    );
    assert_eq!(writes.lock().expect("writes").len(), 2);
    assert_eq!(tx_store.commits(), 2);
    assert_eq!(audit_committer.payloads().len(), 2);

    // Inject audit failure: must fail closed BEFORE any lifecycle state
    // or fenced transaction commit is persisted.
    audit_committer.inject_failure();
    let err = gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire.clone(), "archive", b"req-arch-audit-fail"),
        )
        .expect_err("audit failure must reject lifecycle mutation");
    assert!(err.to_string().contains("ERR_M8_AUDIT_COMMIT"));
    assert_eq!(
        writes.lock().expect("writes").len(),
        2,
        "lifecycle state must not be persisted when audit commit fails"
    );
    assert_eq!(tx_store.commits(), 2);
    assert_eq!(audit_committer.payloads().len(), 2);

    // Simulate process restart: reconstruct ServiceOperationsAdapter
    // (replaying durable audit rows) and ProductionMutationGate
    // (reloading durable revision/fence coordinates).
    drop(gate);
    let restarted_gate = make_lifecycle_gate(
        Arc::clone(&writes),
        scope_digest,
        audit_committer.clone(),
        tx_store.clone(),
    );

    // 3rd "archive" after restart must chain onto the replayed tail and
    // commit with the reloaded (revision=2, fence=4) CAS coordinates.
    let r3 = restarted_gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire.clone(), "archive", b"req-arch-3"),
        )
        .expect("3rd archive after restart must succeed");
    assert_eq!(r3.outcome, "host-accepted");
    assert_eq!(
        tx_store.load_coordinates(MUTATION_GATE_SUBJECT),
        DurableCoordinates {
            revision: 3,
            fence: 6
        }
    );

    // Exercise export, cancel, unauthorized purge (no state/audit write),
    // and authorized Operator purge.
    restarted_gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire.clone(), "export", b"req-exp-1"),
        )
        .expect("export must succeed");
    restarted_gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire.clone(), "cancel", b"req-can-1"),
        )
        .expect("cancel must succeed");
    let denied = restarted_gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire.clone(), "purge", b"req-purge-denied"),
        )
        .expect_err("non-operator purge must be rejected before audit/state write");
    assert!(matches!(denied, TransportError::ScopeDenied));
    assert_eq!(audit_committer.payloads().len(), 5);
    assert_eq!(writes.lock().expect("writes").len(), 5);

    restarted_gate
        .handle_authenticated(
            PeerRole::Operator,
            "operator-1",
            lifecycle_request(wire, "purge", b"req-purge-1"),
        )
        .expect("operator purge must succeed");

    // Replay all AUDIT_SUBJECT rows through AuditChain::replay and
    // verify unbroken linkage, actions, subject digest, and scoped alias.
    let events = decode_audit_payloads(&audit_committer.payloads()).expect("decode all");
    let chain = pqvcs_server_ops::hosted_operations::AuditChain::replay(&events)
        .expect("AuditChain::replay must succeed over all AUDIT_SUBJECT rows");
    assert_eq!(chain.event_count(), 6);
    assert_eq!(chain.scope_digest(), &scope_digest);

    let actions: Vec<AuditAction> = events.iter().map(|event| event.fact().action).collect();
    assert_eq!(
        actions,
        vec![
            AuditAction::Archive,
            AuditAction::Archive,
            AuditAction::Archive,
            AuditAction::Export,
            AuditAction::Lifecycle,
            AuditAction::Purge,
        ]
    );
    let archive_subject_digest = sha384(ARCHIVE_STATE_SUBJECT);
    for event in &events {
        assert_eq!(event.fact().subject_digest, archive_subject_digest);
    }
    assert_eq!(
        events[0].fact().actor_alias,
        actor_alias(&scope_digest, "client-1")
    );
    assert_eq!(
        events[5].fact().actor_alias,
        actor_alias(&scope_digest, "operator-1")
    );
    assert_ne!(
        actor_alias(&scope_digest, "client-1"),
        actor_alias(&[0x55; 48], "client-1"),
        "actor alias must be bound to scope_digest"
    );
}

#[test]
fn corrupted_audit_payload_fails_replay_closed() {
    let scope_digest = [9u8; 48];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let writes = Arc::new(Mutex::new(Vec::new()));
    let audit_committer = DurableTestAuditCommitter::default();
    let tx_store = StrictFencedTxStore::default();
    let gate = make_lifecycle_gate(writes, scope_digest, audit_committer.clone(), tx_store);
    gate.handle_authenticated(
        PeerRole::Client,
        "client-1",
        lifecycle_request(wire, "archive", b"req-corrupt-1"),
    )
    .expect("archive must succeed");
    let mut corrupted = audit_committer.payloads();
    corrupted[0][0] ^= 0xff;
    assert!(
        decode_audit_payloads(&corrupted).is_err(),
        "corrupted audit row must fail closed on replay"
    );
}
