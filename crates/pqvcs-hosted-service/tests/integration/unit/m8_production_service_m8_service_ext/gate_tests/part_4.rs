use super::*;

#[test]
fn inline_lifecycle_gate_denial_leaves_no_outer_audit_or_custody_and_missing_custody_blocks() {
    struct OutcomeHandler {
        outcome: &'static str,
        reject: bool,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl ServiceHandler for OutcomeHandler {
        fn handle(
            &self,
            _role: PeerRole,
            request: HostedRequest,
        ) -> Result<HostedResponse, TransportError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.reject {
                return Err(TransportError::Rejected(
                    "malformed lifecycle payload".into(),
                ));
            }
            HostedResponse::new(request.request_id, self.outcome, Vec::new())
        }
    }

    let scope_digest = [9u8; 48];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");

    for (outcome, reject, req_id) in [
        ("host-deny-scope", false, b"f2-deny-scope".as_slice()),
        ("host-retention-expired", false, b"f2-expired".as_slice()),
        ("host-conflict", false, b"f2-conflict".as_slice()),
        ("", true, b"f2-malformed".as_slice()),
    ] {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let audit_committer = DurableTestAuditCommitter::default();
        let tx_store = StrictFencedTxStore::default();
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
        let operations = ServiceOperationsAdapter::new(
            audit_committer.clone(),
            Some(NullSink),
            Default::default(),
            OnCallSchedule::new(slots).expect("schedule"),
        )
        .expect("operations");
        let coordinator = TransactionCoordinator::new(tx_store.clone(), AcceptCoverage);
        let recovery = RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
        let gate = ProductionMutationGate::new(
            OutcomeHandler {
                outcome,
                reject,
                calls: Arc::clone(&calls),
            },
            scope_digest,
            1000,
            operations,
            test_bindings(),
            recovery,
            Some(coordinator),
        )
        .with_inline_lifecycle_transactions();

        let result = gate.handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire.clone(), "archive", req_id),
        );
        if reject {
            assert!(result.is_err());
        } else {
            assert_eq!(result.expect("denial response").outcome, outcome);
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            audit_committer.payloads().is_empty(),
            "denied/rejected lifecycle op must never commit outer Accepted audit"
        );
        assert_eq!(
            tx_store.commits(),
            0,
            "denied/rejected lifecycle op must never commit outer mutation gate tx"
        );
    }

    // Missing custody still fails closed before inner handler runs.
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let recovery = RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
    let no_custody_gate = ProductionMutationGate::<
        OutcomeHandler,
        MemAuditCommitter,
        NullSink,
        StrictFencedTxStore,
        AcceptCoverage,
    >::new(
        OutcomeHandler {
            outcome: "host-accepted",
            reject: false,
            calls: Arc::clone(&calls),
        },
        scope_digest,
        1000,
        test_ops(),
        test_bindings(),
        recovery,
        None,
    )
    .with_inline_lifecycle_transactions();
    let err = no_custody_gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            lifecycle_request(wire, "archive", b"f2-no-custody"),
        )
        .expect_err("missing custody must block inline lifecycle mutation");
    assert!(err.to_string().contains("ERR_M8_CUSTODY_UNAVAILABLE"));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn f1_f2_inline_lifecycle_and_control_plane_streams_reconcile_checkpoints_and_restart() {
    use pqvcs_hosted_service::operations::AuditChainStream;
    use pqvcs_server_ops::hosted_operations::{
        commit_scoped_mutation, AuditAction, AuditEventFact, AuditOutcome, ScopedMutationFact,
    };

    let scope1 = [0x31u8; 48];
    let scope2 = [0x32u8; 48];
    let wire1 =
        WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire1");
    let wire2 =
        WireScope::new([9; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire2");

    let cp_chains: Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let lc_chains: Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    let append_event = |chains: &Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>>,
                        scope: [u8; 48],
                        action: AuditAction,
                        subject: &[u8],
                        rev: u64| {
        let mut guard = chains.lock().unwrap();
        let chain = guard
            .entry(scope)
            .or_insert_with(|| AuditChain::new(scope).expect("chain"));
        let mut committer = MemAuditCommitter {
            commits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let fact = AuditEventFact {
            scope_digest: scope,
            actor_alias: [rev as u8; 16],
            request_digest: [rev as u8; 48],
            action,
            subject_digest: sha384(subject),
            revision: rev,
            outcome: AuditOutcome::Accepted,
            time_ms: 1_000 + rev,
        };
        let mutation = ScopedMutationFact {
            subject_digest: sha384(subject),
            revision: rev,
            effect_digest: [rev as u8; 48],
        };
        commit_scoped_mutation(chain, &mut committer, fact, mutation)
            .expect("append synthetic audit event");
    };

    struct DualInlineHandler {
        wire1: WireScope,
        scope1: [u8; 48],
        scope2: [u8; 48],
        cp_chains: Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>>,
        lc_chains: Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>>,
    }

    impl ServiceHandler for DualInlineHandler {
        fn handle(
            &self,
            _role: PeerRole,
            request: HostedRequest,
        ) -> Result<HostedResponse, TransportError> {
            let scope = if request.scope == self.wire1 {
                self.scope1
            } else {
                self.scope2
            };
            if control_plane_transactional_request(&request) {
                let mut guard = self.cp_chains.lock().unwrap();
                let chain = guard
                    .entry(scope)
                    .or_insert_with(|| AuditChain::new(scope).expect("cp chain"));
                let rev = chain.event_count() + 1;
                let mut committer = MemAuditCommitter {
                    commits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                };
                commit_scoped_mutation(
                    chain,
                    &mut committer,
                    AuditEventFact {
                        scope_digest: scope,
                        actor_alias: [1; 16],
                        request_digest: sha384(&request.request_id),
                        action: AuditAction::PolicyPublish,
                        subject_digest: sha384(b"hosted-control-plane"),
                        revision: rev,
                        outcome: AuditOutcome::Accepted,
                        time_ms: 1_000 + rev,
                    },
                    ScopedMutationFact {
                        subject_digest: sha384(b"hosted-control-plane"),
                        revision: rev,
                        effect_digest: [1; 48],
                    },
                )
                .expect("cp commit");
            } else {
                let mut guard = self.lc_chains.lock().unwrap();
                let chain = guard
                    .entry(scope)
                    .or_insert_with(|| AuditChain::new(scope).expect("lc chain"));
                let rev = chain.event_count() + 1;
                let mut committer = MemAuditCommitter {
                    commits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                };
                commit_scoped_mutation(
                    chain,
                    &mut committer,
                    AuditEventFact {
                        scope_digest: scope,
                        actor_alias: [2; 16],
                        request_digest: sha384(&request.request_id),
                        action: AuditAction::Archive,
                        subject_digest: sha384(ARCHIVE_STATE_SUBJECT),
                        revision: rev,
                        outcome: AuditOutcome::Accepted,
                        time_ms: 1_000 + rev,
                    },
                    ScopedMutationFact {
                        subject_digest: sha384(ARCHIVE_STATE_SUBJECT),
                        revision: rev,
                        effect_digest: [2; 48],
                    },
                )
                .expect("lc commit");
            }
            HostedResponse::new(request.request_id, "host-accepted", Vec::new())
        }
    }

    let build_gate = || {
        let cp_src = Arc::clone(&cp_chains);
        let lc_src = Arc::clone(&lc_chains);
        let mut gate = ProductionMutationGate::new(
            DualInlineHandler {
                wire1: wire1.clone(),
                scope1,
                scope2,
                cp_chains: Arc::clone(&cp_chains),
                lc_chains: Arc::clone(&lc_chains),
            },
            scope1,
            1_000,
            test_ops(),
            test_bindings(),
            RecoveryCoordinator::new(scope1, [8; 48], [6; 48]).unwrap(),
            Some(TransactionCoordinator::new(
                StrictFencedTxStore::default(),
                AcceptCoverage,
            )),
        )
        .with_inline_lifecycle_transactions()
        .with_audit_source(Arc::new(move || Ok(cp_src.lock().unwrap().clone())))
        .expect("cp audit source")
        .with_lifecycle_audit_source(Arc::new(move || Ok(lc_src.lock().unwrap().clone())))
        .expect("lc audit source");
        gate.scope_digests.insert(wire1.clone(), scope1);
        gate.scope_digests.insert(wire2.clone(), scope2);
        gate
    };

    let gate = build_gate();
    // Team 1 performs both control-plane and inline lifecycle mutations.
    let mut cp_req = lifecycle_request(wire1.clone(), "policy-publish", b"f1f2-cp-1");
    cp_req.operation = "policy-publish".to_owned();
    assert_eq!(
        gate.handle_authenticated(PeerRole::Client, "t1", cp_req)
            .expect("t1 policy")
            .outcome,
        "host-accepted"
    );
    assert_eq!(
        gate.handle_authenticated(
            PeerRole::Client,
            "t1",
            lifecycle_request(wire1.clone(), "archive", b"f1f2-lc-1"),
        )
        .expect("t1 archive")
        .outcome,
        "host-accepted"
    );
    // Team 2 performs only inline lifecycle mutation.
    assert_eq!(
        gate.handle_authenticated(
            PeerRole::Client,
            "t2",
            lifecycle_request(wire2.clone(), "cancel", b"f1f2-lc-2"),
        )
        .expect("t2 cancel")
        .outcome,
        "host-accepted"
    );

    let (cp1_synced, cp1_lifecycle, cp2_unique) = {
        let ops = gate.operations.lock().unwrap();
        assert!(
            ops.audit_checkpoint(scope1, 1_500).is_err(),
            "mixed scope with Synced + Lifecycle streams must fail closed on unstreamed checkpoint"
        );
        let cp1_synced = ops
            .audit_checkpoint_for_stream(AuditChainStream::Synced, scope1, 1_500)
            .expect("scope1 synced checkpoint");
        let cp1_lifecycle = ops
            .audit_checkpoint_for_stream(AuditChainStream::Lifecycle, scope1, 1_500)
            .expect("scope1 lifecycle checkpoint");
        let cp2_unique = ops
            .audit_checkpoint(scope2, 1_500)
            .expect("scope2 unique lifecycle checkpoint");
        assert_eq!(cp1_synced.event_count(), 1);
        assert_eq!(cp1_lifecycle.event_count(), 1);
        assert_eq!(cp2_unique.event_count(), 1);
        assert_ne!(cp1_synced.head_digest(), cp1_lifecycle.head_digest());
        (cp1_synced, cp1_lifecycle, cp2_unique)
    };

    // Simulate restart: new gate re-syncs both streams from durable state and verifies all checkpoints.
    let restarted = build_gate();
    {
        let ops = restarted.operations.lock().unwrap();
        ops.verify_independent_audit_checkpoint_for_stream(AuditChainStream::Synced, &cp1_synced)
            .expect("restarted scope1 synced checkpoint");
        ops.verify_independent_audit_checkpoint_for_stream(
            AuditChainStream::Lifecycle,
            &cp1_lifecycle,
        )
        .expect("restarted scope1 lifecycle checkpoint");
        ops.verify_independent_audit_checkpoint(&cp2_unique)
            .expect("restarted scope2 lifecycle checkpoint");
    }
    // Silence helper unused warning if refactored later by exercising a second event.
    append_event(
        &lc_chains,
        scope2,
        AuditAction::Export,
        ARCHIVE_STATE_SUBJECT,
        2,
    );
    restarted
        .sync_inline_lifecycle_audit_chains()
        .expect("monotonic lifecycle sync");
    assert_eq!(
        restarted
            .operations
            .lock()
            .unwrap()
            .audit_checkpoint_for_stream(AuditChainStream::Lifecycle, scope2, 1_600)
            .expect("updated scope2 lifecycle checkpoint")
            .event_count(),
        2
    );
}

#[test]
fn control_plane_admission_provider_borrows_scope_and_enforces_conflicts() {
    use pqvcs_wire::hosted_enrollment::{
        EvidenceClass, HostedGrant, RetentionTerms, TransferChoices, TransferKind,
    };

    let (ws_replayed, cs_replayed) = make_scope(1, 2, 5, "refs/heads/main");
    let (ws_configured_only, cs_configured_only) = make_scope(2, 2, 5, "refs/heads/configured");
    let (ws_conflict, cs_conflict_replayed) = make_scope(3, 2, 5, "refs/heads/conflict");
    let (_, cs_conflict_configured) = make_scope(3, 2, 6, "refs/heads/conflict");
    let (ws_unknown, _) = make_scope(9, 9, 5, "refs/heads/unknown");

    let service = Arc::new(ControlPlaneService::open(MemStateStore::default()).unwrap());
    let enroll = |cs: &CoreScope, req_id: &[u8]| {
        let preview = EnrollmentPreview::new(
            cs.clone(),
            [7; 48],
            BTreeSet::from([HostedGrant::EvidenceWriter]),
            TransferChoices::none().with(TransferKind::EvidenceRetention),
            BTreeSet::from([
                EvidenceClass::EnrollmentMetadata,
                EvidenceClass::AcceptedProofBytes,
            ]),
            RetentionTerms {
                retention_ms: 100,
                cancellation_export_ms: 50,
            },
            [8; 48],
        )
        .unwrap();
        let resp = service
            .enroll_bootstrap(
                "local-operator",
                req_id.to_vec(),
                &preview.encode_vec().unwrap(),
                &["client-a1"],
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    };
    enroll(&cs_replayed, b"enroll-replayed");
    enroll(&cs_conflict_replayed, b"enroll-conflict");

    let inputs = fixture_inputs(&cs_replayed);
    let terms_digest = inputs.terms_digest();
    let domain = FixtureControlDomain::new([0x55; 16]).unwrap();
    let admission = ScopedServiceAdmission::isolated_fixture_control(inputs, domain);

    let provider = ControlPlaneAdmissionProvider {
        service: Arc::clone(&service),
        credential: ControlCredential::IsolatedFixture(domain),
        tenant_id: [0xAA; 16],
        terms_revision: 1,
        terms_digest,
        build_digest: Some([0xBB; 48]),
        trusted_time: TimeIntervalMs::new(100, 100).unwrap(),
        revoked_signer_keys: BTreeSet::new(),
        configured_scopes: BTreeMap::from([
            (ws_configured_only.clone(), cs_configured_only.clone()),
            (ws_conflict.clone(), cs_conflict_configured),
        ]),
    };

    // Replayed-only scope resolves without being in configured_scopes.
    let got_replayed = provider
        .with_scope_admission(&ws_replayed, |view| Ok(view.core_scope.clone()))
        .unwrap();
    assert_eq!(got_replayed, cs_replayed);

    // Configured-only scope resolves without being replayed yet.
    let got_configured = provider
        .with_scope_admission(&ws_configured_only, |view| Ok(view.core_scope.clone()))
        .unwrap();
    assert_eq!(got_configured, cs_configured_only);

    // Conflicting configured vs replayed scope returns InternalError.
    assert_eq!(
        provider.with_scope_admission(&ws_conflict, |_| Ok(())),
        Err(IngressError::InternalError)
    );

    // Unknown scope returns UnknownScope.
    assert_eq!(
        provider.with_scope_admission(&ws_unknown, |_| Ok(())),
        Err(IngressError::UnknownScope)
    );

    // End-to-end ProductionDispatcher parity across handle_authenticated and rechecks.
    let dispatcher = ProductionDispatcher::with_extractor(
        admission,
        provider,
        ControlPlaneScopeExtractor,
        AcceptHandler,
    );
    let resp = dispatcher
        .handle_authenticated(
            PeerRole::Client,
            "client-a1",
            HostedRequest {
                scope: ws_replayed.clone(),
                operation: "archive".to_owned(),
                request_id: b"archive-1".to_vec(),
                expected_revision: 0,
                payload: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(resp.outcome, "host-accepted");
    assert!(dispatcher
        .recheck_before_effect("client-a1", "archive", &ws_replayed)
        .is_ok());
    assert!(dispatcher
        .recheck_job("client-a1", "archive", &ws_replayed)
        .is_ok());
}

#[test]
fn durable_audit_committer_appends_constant_bytes_past_16mib() {
    use pqvcs_hosted_store::{
        JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
        MAX_RECORD_BYTES,
    };

    #[derive(Default)]
    struct BoundedAuditStore {
        head: Option<StateSnapshot>,
        journal: Vec<JournalEntry>,
        commit_calls: usize,
        append_sizes: Vec<(usize, usize)>,
    }

    impl HostedAuditReplay for BoundedAuditStore {
        fn read_audit_payloads(&mut self, _subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
            Ok(Vec::new())
        }
    }

    impl HostedStateStore for BoundedAuditStore {
        fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
            Ok(self.head.clone())
        }

        fn commit(
            &mut self,
            _subject: &[u8],
            _expected_revision: u64,
            _expected_fence: FenceToken,
            _next_fence: FenceToken,
            _state: &[u8],
            _audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<StateCommit, StorageFailure> {
            self.commit_calls += 1;
            Err(StorageFailure::Corrupted)
        }

        fn load_journal(
            &mut self,
            _subject: &[u8],
        ) -> Result<Option<JournalSnapshot>, StorageFailure> {
            Ok(self.head.clone().map(|head| JournalSnapshot {
                head,
                entries: self.journal.clone(),
            }))
        }

        fn append_journal(
            &mut self,
            _subject: &[u8],
            expected_revision: u64,
            expected_fence: FenceToken,
            next_fence: FenceToken,
            head: &[u8],
            event: &[u8],
            audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<StateCommit, StorageFailure> {
            if head.is_empty()
                || head.len() > MAX_RECORD_BYTES
                || event.is_empty()
                || event.len() > MAX_RECORD_BYTES
                || audit.is_empty()
                || audit.len() > MAX_RECORD_BYTES
            {
                return Err(StorageFailure::BoundsExceeded);
            }
            let actual_rev = self.head.as_ref().map_or(0, |s| s.revision);
            let actual_fence = self.head.as_ref().map_or(0, |s| s.fence.get());
            if actual_rev != expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: expected_revision,
                    actual: actual_rev,
                });
            }
            if actual_fence != expected_fence.get() {
                return Err(StorageFailure::FenceMismatch {
                    expected: expected_fence.get(),
                    actual: actual_fence,
                });
            }
            let revision = expected_revision + 1;
            self.head = Some(StateSnapshot {
                bytes: head.to_vec(),
                revision,
                fence: next_fence,
            });
            self.journal.push(JournalEntry {
                sequence: revision,
                payload: event.to_vec(),
            });
            self.append_sizes.push((head.len(), event.len()));
            Ok(StateCommit {
                revision,
                fence: next_fence,
            })
        }

        fn reserve_pending(
            &mut self,
            _operation: &[u8],
            _request_id: &[u8],
            _subject: &[u8],
            _request_digest: [u8; 48],
        ) -> Result<(), StorageFailure> {
            Ok(())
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
            Ok(())
        }

        fn resolve(
            &mut self,
            _operation: &[u8],
            _request_id: &[u8],
        ) -> Result<PendingResolution, StorageFailure> {
            Ok(PendingResolution::Absent)
        }
    }

    let (mut committer, replayed) =
        DurableAuditCommitter::open(BoundedAuditStore::default()).expect("open audit committer");
    assert!(replayed.is_empty());
    // Build one canonical AuditEvent via AuditEvent::decode and commit
    // enough entries (~390 bytes each) to exceed 16 MiB (MAX_RECORD_BYTES)
    // of cumulative audit data.
    let mut raw_event = pqvcs_server_ops::hosted_operations::AUDIT_EVENT_TAG.to_vec();
    let _ = put_b(&mut raw_event, &[1u8; 48]);
    let _ = put_b(&mut raw_event, &[2u8; 16]);
    let _ = put_b(&mut raw_event, &[3u8; 48]);
    put_u64(&mut raw_event, AuditAction::EvidenceWrite.code());
    let _ = put_b(&mut raw_event, &[4u8; 48]);
    put_u64(&mut raw_event, 1);
    put_u64(&mut raw_event, AuditOutcome::Accepted.code());
    put_u64(&mut raw_event, 1_000);
    let _ = put_b(&mut raw_event, &[0u8; 48]);
    let event = AuditEvent::decode(&raw_event).expect("canonical audit event");

    let commits = 45_000u64;
    for rev in 1..=commits {
        let mutation = ScopedMutationFact {
            subject_digest: [4; 48],
            revision: rev,
            effect_digest: [5; 48],
        };
        let receipt = committer
            .commit_mutation_with_audit(&mutation, &event)
            .expect("append audit commit");
        assert_eq!(receipt.commit_sequence, rev);
    }
    assert_eq!(committer.store.commit_calls, 0);
    assert_eq!(committer.store.append_sizes.len(), commits as usize);
    let first = committer.store.append_sizes[0];
    let last = *committer.store.append_sizes.last().unwrap();
    assert_eq!(first.0, AUDIT_HEAD_TAG.len() + 8);
    assert_eq!(first.0, last.0, "audit head size must remain constant");
    assert_eq!(
        first.1, last.1,
        "audit entry size must remain constant O(B) per commit"
    );
    let total_entry_bytes: usize = committer.store.append_sizes.iter().map(|(_, e)| *e).sum();
    assert!(
        total_entry_bytes > MAX_RECORD_BYTES,
        "cumulative audit data ({total_entry_bytes} bytes) must exceed MAX_RECORD_BYTES ({MAX_RECORD_BYTES})"
    );
}
