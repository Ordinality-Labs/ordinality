use super::*;

#[test]
fn f1_mixed_control_plane_and_lifecycle_and_multi_team_restart_preserves_scoped_checkpoints() {
    use pqvcs_hosted_service::operations::AuditChainStream;
    use pqvcs_hosted_service::payload;
    use pqvcs_hosted_store::{
        HostedAuditReplay, HostedStateStore, PendingResolution, StateCommit, StateSnapshot,
    };
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord};
    use pqvcs_server_ops::hosted_operations::AuditCheckpoint;
    use pqvcs_server_proofs::change_proof::canonical_policy_digest;
    use pqvcs_wire::hosted_enrollment::{
        EvidenceClass, HostedGrant, HostedRepositoryIdentity, RetentionTerms, TransferChoices,
        TransferKind,
    };

    type IntentKey = (Vec<u8>, Vec<u8>);
    type IntentEntry = (OperationIntent, Option<FencedCommitReceipt>);

    #[derive(Default)]
    struct CpState {
        state: Option<(u64, u64, Vec<u8>)>,
        journal: BTreeMap<u64, Vec<u8>>,
        intents: BTreeMap<IntentKey, IntentEntry>,
        audits: Vec<Vec<u8>>,
    }

    #[derive(Clone, Default)]
    struct CpStore(Arc<Mutex<CpState>>);

    impl HostedStateStore for CpStore {
        fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .state
                .as_ref()
                .map(|(rev, fence, bytes)| StateSnapshot {
                    revision: *rev,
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

    impl HostedAuditReplay for CpStore {
        fn read_audit_payloads(&mut self, _subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
            Ok(self.0.lock().unwrap().audits.clone())
        }
    }

    impl FencedTransactionStore for CpStore {
        fn resolve_operation(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
        ) -> Result<FencedResolution, StorageFailure> {
            let inner = self.0.lock().unwrap();
            match inner
                .intents
                .get(&(operation.to_vec(), request_id.to_vec()))
            {
                None => Ok(FencedResolution::Absent),
                Some((intent, None)) => Ok(FencedResolution::Pending {
                    intent: intent.clone(),
                    reservation_fence: 0,
                }),
                Some((intent, Some(receipt))) => Ok(FencedResolution::Committed {
                    intent: intent.clone(),
                    receipt: Box::new(receipt.clone()),
                }),
            }
        }
        fn reserve_operation(
            &mut self,
            intent: &OperationIntent,
            _commit: &CommitInput,
        ) -> Result<(), StorageFailure> {
            self.0.lock().unwrap().intents.insert(
                (intent.operation.clone(), intent.request_id.clone()),
                (intent.clone(), None),
            );
            Ok(())
        }
        fn write_no_replace(
            &mut self,
            _path: &StoragePath,
            bytes: &[u8],
        ) -> Result<ImmutableWriteReceipt, StorageFailure> {
            Ok(ImmutableWriteReceipt {
                generation: 1,
                fence: FenceToken::new(1),
                digest: sha384(bytes),
                existed: false,
            })
        }
        fn delete_no_replace(
            &mut self,
            _path: &StoragePath,
            _expected_generation: u64,
            _expected_fence: FenceToken,
        ) -> Result<(), StorageFailure> {
            Ok(())
        }
        fn commit_operation(
            &mut self,
            intent: &OperationIntent,
            _objects: &[ImmutableObject],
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
            if !commit.audit.is_empty() {
                inner.audits.push(commit.audit.clone());
            }
            let receipt = FencedCommitReceipt {
                revision,
                fence: FenceToken::new(fence),
                result: commit.result.clone(),
                state_digest: sha384(&commit.state),
                audit_digest: sha384(&commit.audit),
                outbox_digest: [0; 48],
                quota_digest: [0; 48],
                effect_digest: sha384(&commit.state),
            };
            inner.intents.insert(
                (intent.operation.clone(), intent.request_id.clone()),
                (intent.clone(), Some(receipt.clone())),
            );
            Ok(receipt)
        }
    }

    struct MixedHandler {
        cp: Arc<ControlPlaneService<CpStore>>,
        lc_writes: Arc<Mutex<Vec<String>>>,
    }

    impl ServiceHandler for MixedHandler {
        fn handle(
            &self,
            role: PeerRole,
            request: HostedRequest,
        ) -> Result<HostedResponse, TransportError> {
            self.handle_authenticated(role, "", request)
        }
        fn handle_authenticated(
            &self,
            role: PeerRole,
            identity: &str,
            request: HostedRequest,
        ) -> Result<HostedResponse, TransportError> {
            if control_plane_transactional_request(&request) {
                self.cp.handle_authenticated(role, identity, request)
            } else {
                self.lc_writes
                    .lock()
                    .unwrap()
                    .push(request.operation.clone());
                Ok(HostedResponse {
                    request_id: request.request_id,
                    outcome: "host-accepted".to_owned(),
                    result: Vec::new(),
                })
            }
        }
    }

    let make_scope = |team: u8| -> (CoreScope, WireScope, [u8; 48]) {
        let core = CoreScope::new(
            [team; 16],
            HostedRepositoryIdentity::new(
                [team + 10; 16],
                1,
                b"sha384".to_vec(),
                Profile::Strict.id().to_vec(),
            )
            .unwrap(),
            [team + 40; 16],
            [team + 50; 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap();
        let wire = WireScope::new(
            core.team_id,
            core.repository.repository_id,
            core.authority_journal_id,
            core.target_log_id,
            "refs/heads/main",
        )
        .unwrap();
        let digest = hosted_scope_digest(&core).unwrap();
        (core, wire, digest)
    };

    let make_enroll_preview = |core: &CoreScope, key: &KeyPair| -> Vec<u8> {
        let transfers = TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::ReviewSharing);
        EnrollmentPreview::new(
            core.clone(),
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
        .unwrap()
    };

    let make_policy = |core: &CoreScope,
                       wire: &WireScope,
                       key: &KeyPair,
                       epoch: u64,
                       pred: Option<[u8; 48]>,
                       req_id: &[u8]|
     -> (HostedRequest, [u8; 48]) {
        let policy_bytes = format!("f1-policy-{epoch}").into_bytes();
        let digest = canonical_policy_digest(&policy_bytes);
        let record = HostedPolicyRelease {
            team_id: core.team_id.to_vec(),
            repository: core.repository.repository_id.to_vec(),
            branch_or_target: core.target.clone(),
            policy_id: vec![8; 48],
            epoch,
            version: epoch,
            policy_digest: digest.to_vec(),
            predecessor_policy_digest: pred.map_or_else(Vec::new, |d| d.to_vec()),
            policy_bytes,
        };
        let signed = SignedRecord::sign(&record, key, Profile::Strict).unwrap();
        let release = StoredRecord::from_signed(&signed).encode().unwrap();
        let key_file = PublicKeyFile {
            key: key.public().clone(),
        }
        .encode()
        .unwrap();
        (
            HostedRequest {
                scope: wire.clone(),
                operation: "policy-publish".to_owned(),
                request_id: req_id.to_vec(),
                expected_revision: 0,
                payload: payload::policy(wire, &key_file, &release),
            },
            digest,
        )
    };

    let (core1, wire1, digest1) = make_scope(1);
    let (core2, wire2, digest2) = make_scope(2);
    let mut configured_scopes = BTreeMap::new();
    configured_scopes.insert(wire1.clone(), core1.clone());
    configured_scopes.insert(wire2.clone(), core2.clone());

    let cp_store = CpStore::default();
    let audit_committer = DurableTestAuditCommitter::default();
    let tx_store = StrictFencedTxStore::default();
    let lc_writes = Arc::new(Mutex::new(Vec::new()));

    let open_gate = |cp_store: &CpStore,
                     audit_committer: &DurableTestAuditCommitter,
                     tx_store: &StrictFencedTxStore,
                     lc_writes: &Arc<Mutex<Vec<String>>>| {
        let cp = Arc::new(ControlPlaneService::open(cp_store.clone()).unwrap());
        cp.install_transaction_coordinator(
            cp_store.clone(),
            AcceptCoverage,
            ControlPlaneOperationsAudit::new(digest1, 1_500).unwrap(),
        )
        .unwrap();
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
        let mut ops = ServiceOperationsAdapter::new(
            audit_committer.clone(),
            Some(NullSink),
            Default::default(),
            OnCallSchedule::new(slots).unwrap(),
        )
        .unwrap();
        let replayed = decode_audit_payloads(&audit_committer.payloads()).unwrap();
        ops.replay_scoped_audit_events(&replayed).unwrap();
        let coords = tx_store.load_coordinates(MUTATION_GATE_SUBJECT);
        let cp_source = Arc::clone(&cp);
        ProductionMutationGate::with_coordinates(
            MixedHandler {
                cp: Arc::clone(&cp),
                lc_writes: Arc::clone(lc_writes),
            },
            digest1,
            1_500,
            ops,
            test_bindings(),
            RecoveryCoordinator::new(digest1, [8; 48], [6; 48]).unwrap(),
            Some(TransactionCoordinator::new(
                tx_store.clone(),
                AcceptCoverage,
            )),
            coords,
        )
        .with_configured_scopes(&configured_scopes)
        .unwrap()
        .with_audit_source(Arc::new(move || cp_source.audit_chains()))
        .unwrap()
    };

    let key1 = KeyPair::generate(Profile::Strict).unwrap();
    let key2 = KeyPair::generate(Profile::Strict).unwrap();
    let gate = open_gate(&cp_store, &audit_committer, &tx_store, &lc_writes);

    // 1. Team 1 enroll (control-plane only so far): unqualified checkpoint works.
    let preview1 = make_enroll_preview(&core1, &key1);
    let r1 = gate
        .inner
        .cp
        .enroll_bootstrap("alice", b"req-t1-enroll".to_vec(), &preview1, &["alice"])
        .expect("team 1 enroll");
    assert_eq!(r1.outcome, "host-accepted");
    gate.sync_inline_audit_chains()
        .expect("sync team 1 enroll audit");
    let cp_t1_cp_initial = gate
        .operations
        .lock()
        .unwrap()
        .audit_checkpoint(digest1, 1_600)
        .expect("single-stream unqualified checkpoint must succeed");
    gate.operations
        .lock()
        .unwrap()
        .verify_independent_audit_checkpoint(&cp_t1_cp_initial)
        .expect("single-stream unqualified checkpoint must verify");

    // 2. Team 1 lifecycle archive (mixed stream on Team 1).
    let r2 = gate
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_request(wire1.clone(), "archive", b"req-t1-arch"),
        )
        .expect("team 1 archive");
    assert_eq!(r2.outcome, "host-accepted");

    // 3. Team 1 control-plane policy-publish after lifecycle archive must succeed.
    let (pol1_e0, pol1_d0) = make_policy(&core1, &wire1, &key1, 0, None, b"req-t1-pol-0");
    let r3 = gate
        .handle_authenticated(PeerRole::Client, "alice", pol1_e0)
        .expect("team 1 policy-publish after lifecycle archive must succeed");
    assert_eq!(r3.outcome, "host-accepted");

    // 4. Team 2 enroll + lifecycle archive + export (multi-team mixed + lifecycle).
    let preview2 = make_enroll_preview(&core2, &key2);
    let r4 = gate
        .inner
        .cp
        .enroll_bootstrap("alice", b"req-t2-enroll".to_vec(), &preview2, &["alice"])
        .expect("team 2 enroll");
    assert_eq!(r4.outcome, "host-accepted");
    gate.sync_inline_audit_chains()
        .expect("sync team 2 enroll audit");
    let r5 = gate
        .handle_authenticated(
            PeerRole::Client,
            "bob",
            lifecycle_request(wire2.clone(), "archive", b"req-t2-arch"),
        )
        .expect("team 2 archive");
    assert_eq!(r5.outcome, "host-accepted");
    let r6 = gate
        .handle_authenticated(
            PeerRole::Client,
            "bob",
            lifecycle_request(wire2.clone(), "export", b"req-t2-exp"),
        )
        .expect("team 2 export");
    assert_eq!(r6.outcome, "host-accepted");

    // On mixed-stream scopes, unqualified checkpoint APIs must fail closed
    // rather than silently choosing one stream or allowing cross-stream substitution.
    {
        let ops = gate.operations.lock().unwrap();
        assert!(
            ops.audit_checkpoint(digest1, 2_000).is_err(),
            "mixed-stream unqualified audit_checkpoint must fail closed"
        );
        assert!(
            ops.verify_independent_audit_checkpoint(&cp_t1_cp_initial)
                .is_err(),
            "mixed-stream unqualified verification must fail closed"
        );
    }

    // Capture strict stream-bound checkpoints for both teams and both streams.
    let (cp_t1_synced, cp_t1_ops, cp_t2_synced, cp_t2_ops) = {
        let ops = gate.operations.lock().unwrap();
        let t1_s = ops
            .audit_checkpoint_for_stream(AuditChainStream::Synced, digest1, 2_000)
            .expect("team 1 synced checkpoint");
        let t1_o = ops
            .audit_checkpoint_for_stream(AuditChainStream::Operations, digest1, 2_000)
            .expect("team 1 operations checkpoint");
        let t2_s = ops
            .audit_checkpoint_for_stream(AuditChainStream::Synced, digest2, 2_000)
            .expect("team 2 synced checkpoint");
        let t2_o = ops
            .audit_checkpoint_for_stream(AuditChainStream::Operations, digest2, 2_000)
            .expect("team 2 operations checkpoint");
        assert_eq!(t1_s.event_count(), 2);
        assert_eq!(t1_o.event_count(), 1);
        assert_eq!(t2_s.event_count(), 1);
        assert_eq!(t2_o.event_count(), 2);
        (t1_s, t1_o, t2_s, t2_o)
    };

    // 5. Restart: both SUBJECT (control-plane) and AUDIT_SUBJECT (multi-team lifecycle)
    // replay cleanly without cross-stream linkage corruption.
    let restarted = open_gate(&cp_store, &audit_committer, &tx_store, &lc_writes);
    {
        let ops = restarted.operations.lock().unwrap();
        ops.verify_independent_audit_checkpoint_for_stream(AuditChainStream::Synced, &cp_t1_synced)
            .expect("restarted team 1 synced checkpoint must verify");
        ops.verify_independent_audit_checkpoint_for_stream(
            AuditChainStream::Operations,
            &cp_t1_ops,
        )
        .expect("restarted team 1 operations checkpoint must verify");
        ops.verify_independent_audit_checkpoint_for_stream(AuditChainStream::Synced, &cp_t2_synced)
            .expect("restarted team 2 synced checkpoint must verify");
        ops.verify_independent_audit_checkpoint_for_stream(
            AuditChainStream::Operations,
            &cp_t2_ops,
        )
        .expect("restarted team 2 operations checkpoint must verify");

        // Cross-stream substitution must fail closed.
        assert!(
            ops.verify_independent_audit_checkpoint_for_stream(
                AuditChainStream::Synced,
                &cp_t1_ops,
            )
            .is_err(),
            "operations checkpoint must not verify against synced stream"
        );
        assert!(
            ops.verify_independent_audit_checkpoint_for_stream(
                AuditChainStream::Operations,
                &cp_t1_synced,
            )
            .is_err(),
            "synced checkpoint must not verify against operations stream"
        );

        // Stale control-plane checkpoint from before policy-publish must fail closed.
        assert!(
            ops.verify_independent_audit_checkpoint_for_stream(
                AuditChainStream::Synced,
                &cp_t1_cp_initial,
            )
            .is_err(),
            "stale synced checkpoint must fail verification"
        );

        // Tampered checkpoint head must fail closed.
        let mut tampered_bytes = cp_t1_ops.payload().to_vec();
        let head_flip_index = tampered_bytes.len() - 17;
        tampered_bytes[head_flip_index] ^= 0xFF;
        let tampered = AuditCheckpoint::decode(&tampered_bytes).expect("decode tampered");
        assert!(
            ops.verify_independent_audit_checkpoint_for_stream(
                AuditChainStream::Operations,
                &tampered,
            )
            .is_err(),
            "tampered checkpoint must fail verification"
        );
    }

    // 6. Post-restart writes on both streams and both teams continue cleanly,
    // invalidating prior checkpoints on the advanced streams.
    let (pol1_e1, _) = make_policy(&core1, &wire1, &key1, 1, Some(pol1_d0), b"req-t1-pol-1");
    assert_eq!(
        restarted
            .handle_authenticated(PeerRole::Client, "alice", pol1_e1)
            .expect("post-restart team 1 policy-publish")
            .outcome,
        "host-accepted"
    );
    assert_eq!(
        restarted
            .handle_authenticated(
                PeerRole::Client,
                "alice",
                lifecycle_request(wire1.clone(), "export", b"req-t1-exp"),
            )
            .expect("post-restart team 1 export")
            .outcome,
        "host-accepted"
    );
    assert_eq!(
        restarted
            .handle_authenticated(
                PeerRole::Client,
                "bob",
                lifecycle_request(wire2.clone(), "cancel", b"req-t2-can"),
            )
            .expect("post-restart team 2 cancel")
            .outcome,
        "host-accepted"
    );

    {
        let ops = restarted.operations.lock().unwrap();
        assert!(
            ops.verify_independent_audit_checkpoint_for_stream(
                AuditChainStream::Synced,
                &cp_t1_synced,
            )
            .is_err(),
            "advanced team 1 synced stream must reject stale checkpoint"
        );
        assert!(
            ops.verify_independent_audit_checkpoint_for_stream(
                AuditChainStream::Operations,
                &cp_t1_ops,
            )
            .is_err(),
            "advanced team 1 operations stream must reject stale checkpoint"
        );
        assert!(
            ops.verify_independent_audit_checkpoint_for_stream(
                AuditChainStream::Operations,
                &cp_t2_ops,
            )
            .is_err(),
            "advanced team 2 operations stream must reject stale checkpoint"
        );
        // Team 2's synced stream was untouched, so its checkpoint still verifies.
        ops.verify_independent_audit_checkpoint_for_stream(AuditChainStream::Synced, &cp_t2_synced)
            .expect("unadvanced team 2 synced checkpoint must still verify");
    }
}

#[test]
fn f1_multi_team_lifecycle_only_restart_replays_per_scope_and_rejects_broken_link() {
    use pqvcs_kernel::crypto::Profile;
    use pqvcs_wire::hosted_enrollment::HostedRepositoryIdentity;

    let make_scope = |team: u8| -> (CoreScope, WireScope, [u8; 48]) {
        let core = CoreScope::new(
            [team; 16],
            HostedRepositoryIdentity::new(
                [team + 10; 16],
                1,
                b"sha384".to_vec(),
                Profile::Strict.id().to_vec(),
            )
            .unwrap(),
            [team + 40; 16],
            [team + 50; 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap();
        let wire = WireScope::new(
            core.team_id,
            core.repository.repository_id,
            core.authority_journal_id,
            core.target_log_id,
            "refs/heads/main",
        )
        .unwrap();
        let digest = hosted_scope_digest(&core).unwrap();
        (core, wire, digest)
    };

    let (core1, wire1, digest1) = make_scope(11);
    let (core2, wire2, digest2) = make_scope(12);
    let mut configured_scopes = BTreeMap::new();
    configured_scopes.insert(wire1.clone(), core1);
    configured_scopes.insert(wire2.clone(), core2);

    let writes = Arc::new(Mutex::new(Vec::new()));
    let audit_committer = DurableTestAuditCommitter::default();
    let tx_store = StrictFencedTxStore::default();

    let open_lc = |audit_committer: &DurableTestAuditCommitter, tx_store: &StrictFencedTxStore| {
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
        let mut ops = ServiceOperationsAdapter::new(
            audit_committer.clone(),
            Some(NullSink),
            Default::default(),
            OnCallSchedule::new(slots).unwrap(),
        )
        .unwrap();
        let replayed = decode_audit_payloads(&audit_committer.payloads()).unwrap();
        ops.replay_scoped_audit_events(&replayed).unwrap();
        let coords = tx_store.load_coordinates(MUTATION_GATE_SUBJECT);
        ProductionMutationGate::with_coordinates(
            RecordingLifecycleHandler {
                writes: Arc::clone(&writes),
            },
            digest1,
            1_000,
            ops,
            test_bindings(),
            RecoveryCoordinator::new(digest1, [8; 48], [6; 48]).unwrap(),
            Some(TransactionCoordinator::new(
                tx_store.clone(),
                AcceptCoverage,
            )),
            coords,
        )
        .with_configured_scopes(&configured_scopes)
        .unwrap()
    };

    let gate = open_lc(&audit_committer, &tx_store);
    assert_eq!(
        gate.handle_authenticated(
            PeerRole::Client,
            "t1-user",
            lifecycle_request(wire1.clone(), "archive", b"req-mt-1"),
        )
        .expect("team 1 archive")
        .outcome,
        "host-accepted"
    );
    assert_eq!(
        gate.handle_authenticated(
            PeerRole::Client,
            "t2-user",
            lifecycle_request(wire2.clone(), "archive", b"req-mt-2"),
        )
        .expect("team 2 archive")
        .outcome,
        "host-accepted"
    );
    assert_eq!(
        gate.handle_authenticated(
            PeerRole::Client,
            "t1-user",
            lifecycle_request(wire1.clone(), "export", b"req-mt-3"),
        )
        .expect("team 1 export")
        .outcome,
        "host-accepted"
    );

    let cp1 = gate
        .operations
        .lock()
        .unwrap()
        .audit_checkpoint(digest1, 1_500)
        .expect("team 1 checkpoint");
    let cp2 = gate
        .operations
        .lock()
        .unwrap()
        .audit_checkpoint(digest2, 1_500)
        .expect("team 2 checkpoint");
    assert_eq!(cp1.event_count(), 2);
    assert_eq!(cp2.event_count(), 1);

    // Restart with multi-team AUDIT_SUBJECT rows must succeed and verify both checkpoints.
    let restarted = open_lc(&audit_committer, &tx_store);
    {
        let ops = restarted.operations.lock().unwrap();
        ops.verify_independent_audit_checkpoint(&cp1)
            .expect("restarted team 1 checkpoint");
        ops.verify_independent_audit_checkpoint(&cp2)
            .expect("restarted team 2 checkpoint");
    }

    // Dropping the first Team 1 row breaks Team 1's genesis link and must fail closed.
    let all_events = decode_audit_payloads(&audit_committer.payloads()).unwrap();
    let broken_events = all_events[1..].to_vec();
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
    let mut broken_ops = ServiceOperationsAdapter::new(
        DurableTestAuditCommitter::default(),
        Some(NullSink),
        Default::default(),
        OnCallSchedule::new(slots).unwrap(),
    )
    .unwrap();
    assert!(
        broken_ops
            .replay_scoped_audit_events(&broken_events)
            .is_err(),
        "broken per-scope genesis link must fail closed on replay"
    );
    assert!(
        broken_ops.audit_checkpoint(digest2, 1_500).is_err(),
        "failed multi-scope replay must not partially populate other scopes"
    );
}
