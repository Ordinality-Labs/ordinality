use super::*;

#[test]
fn successful_custody_coverage_allows_ack() {
    let dir = std::env::temp_dir().join(format!("pqvcs-m8-gate-ok-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let secret = [7u8; 32];
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
    let service = Arc::new(BackupCustodyService::new(daemon));
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let scope_digest = [9u8; 48];
    let daemon_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(&wire);

    // Seed signed safety floors in the backup custody daemon.
    let mut signed = SignedSafetyFloors {
        scope: scope_digest,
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

    let custodian =
        BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire.clone(), "svc".into());
    let verifier = BackupCustodyReceiptVerifier::new(&secret).expect("verifier");
    let coverage = CustodyBeforeAckCoverage {
        scope: scope_digest,
        recovery_store: MemRecoveryStore::default(),
        custodian,
        floor_auth: AcceptFloorAuth,
        keys: TestKeyCustody,
        receipt_verifier: verifier,
        separation: test_separation(),
        key_version: 1,
        floors: SafetyFloors::zero(),
        last_acknowledgement: None,
        last_covered_receipt: None,
    };
    let tx_store = MemTxStore::default();
    let tx_commits = tx_store.clone();
    let coordinator = TransactionCoordinator::new(tx_store, coverage);
    let recovery = RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
    let gate = ProductionMutationGate::new(
        AcceptHandler,
        scope_digest,
        1000,
        test_ops(),
        test_bindings(),
        recovery,
        Some(coordinator),
    );

    let response = gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            test_request(wire.clone(), b"req-ok"),
        )
        .expect("custody coverage should allow ack");
    assert_eq!(response.outcome, "host-accepted");
    let retry = gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            test_request(wire.clone(), b"req-ok"),
        )
        .expect("exact retry coverage should allow ack");
    assert_eq!(retry.outcome, "host-accepted");
    assert_eq!(
        tx_commits.commits(),
        1,
        "exact retry must not commit the transaction a second time"
    );
    let second = gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            test_request(wire.clone(), b"req-next"),
        )
        .expect("second custody-covered commit should allow ack");
    assert_eq!(second.outcome, "host-accepted");
    assert_eq!(tx_commits.commits(), 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inline_control_plane_mutation_is_not_appended_after_inner_commit() {
    let scope_digest = [9u8; 48];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let recovery = RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
    let (operations, audit_commits) = test_ops_and_committer();
    let tx_store = MemTxStore::default();
    let tx_commits = tx_store.clone();
    let coordinator = TransactionCoordinator::new(tx_store, AcceptCoverage);
    let gate = ProductionMutationGate::new(
        AcceptHandler,
        scope_digest,
        1000,
        operations,
        test_bindings(),
        recovery,
        Some(coordinator),
    );
    let mut request = test_request(wire, b"req-inline");
    request.operation = "enroll".to_owned();

    let response = gate
        .handle_authenticated(PeerRole::Client, "client-1", request)
        .expect("inline control-plane ack");
    assert_eq!(response.outcome, "host-accepted");
    assert_eq!(
        audit_commits.commits(),
        0,
        "outer gate appended a post-commit operations audit event"
    );
    assert_eq!(
        tx_commits.commits(),
        0,
        "outer gate committed a second control-plane transaction"
    );
}

#[test]
fn missing_custody_blocks_ack_fail_closed() {
    let scope_digest = [9u8; 48];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let recovery = RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
    let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let gate = ProductionMutationGate::<
        CountingAcceptHandler,
        MemAuditCommitter,
        NullSink,
        MemTxStore,
        CustodyBeforeAckCoverage<
            MemRecoveryStore,
            BackupCustodyCoverageCustodian,
            UnconfiguredFloorAuth,
            UnconfiguredKeyCustody,
            BackupCustodyReceiptVerifier,
        >,
    >::new(
        CountingAcceptHandler {
            calls: Arc::clone(&calls),
        },
        scope_digest,
        1000,
        test_ops(),
        test_bindings(),
        recovery,
        None,
    );
    let err = gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            test_request(wire, b"req-missing"),
        )
        .expect_err("missing custody must block ack");
    assert!(err.to_string().contains("ERR_M8_CUSTODY_UNAVAILABLE"));
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "missing custody must be rejected before the inner service can commit"
    );
}

#[test]
fn failed_custody_attestation_blocks_ack_fail_closed() {
    let dir = std::env::temp_dir().join(format!("pqvcs-m8-gate-fail-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let daemon = BackupCustodyDaemon::new(dir.clone(), &[7u8; 32]).expect("daemon");
    let service = Arc::new(BackupCustodyService::new(daemon));
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let scope_digest = [9u8; 48];
    let daemon_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(&wire);

    let mut signed = SignedSafetyFloors {
        scope: scope_digest,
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

    // Intentionally use a mismatched verifier secret so attestation fails
    // after journal write/reread and floor validation have succeeded.
    let custodian = BackupCustodyCoverageCustodian::new(service, wire.clone(), "svc".into());
    let wrong_verifier = BackupCustodyReceiptVerifier::new(&[99u8; 32]).expect("verifier");
    let coverage = CustodyBeforeAckCoverage {
        scope: scope_digest,
        recovery_store: MemRecoveryStore::default(),
        custodian,
        floor_auth: AcceptFloorAuth,
        keys: TestKeyCustody,
        receipt_verifier: wrong_verifier,
        separation: test_separation(),
        key_version: 1,
        floors: SafetyFloors::zero(),
        last_acknowledgement: None,
        last_covered_receipt: None,
    };
    let coordinator = TransactionCoordinator::new(MemTxStore::default(), coverage);
    let recovery = RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
    let gate = ProductionMutationGate::new(
        AcceptHandler,
        scope_digest,
        1000,
        test_ops(),
        test_bindings(),
        recovery,
        Some(coordinator),
    );
    let err = gate
        .handle_authenticated(
            PeerRole::Client,
            "client-1",
            test_request(wire, b"req-fail"),
        )
        .expect_err("failed custody coverage must block ack");
    assert!(err.to_string().contains("ERR_M8_CUSTODY_INDETERMINATE"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn configured_scopes_require_bootstrap_or_pre_enrolled_state() {
    let repo = HostedRepositoryIdentity::new([2u8; 16], 1, b"strict".to_vec(), b"sha384".to_vec())
        .expect("repo");
    let core_a = CoreScope::new(
        [1u8; 16],
        repo.clone(),
        [3u8; 16],
        [4u8; 16],
        b"refs/heads/main".to_vec(),
    )
    .expect("core_a");
    let wire_a = WireScope::new(
        [1u8; 16],
        [2u8; 16],
        [3u8; 16],
        [4u8; 16],
        "refs/heads/main",
    )
    .expect("wire_a");
    let core_b = CoreScope::new(
        [1u8; 16],
        repo,
        [3u8; 16],
        [5u8; 16],
        b"refs/heads/release".to_vec(),
    )
    .expect("core_b");
    let wire_b = WireScope::new(
        [1u8; 16],
        [2u8; 16],
        [3u8; 16],
        [5u8; 16],
        "refs/heads/release",
    )
    .expect("wire_b");

    let configured = BTreeMap::from([
        (wire_a.clone(), core_a.clone()),
        (wire_b.clone(), core_b.clone()),
    ]);

    // Empty enrolled state must be rejected.
    let empty = BTreeMap::new();
    let err = ensure_configured_scopes_enrolled(&configured, &empty)
        .expect_err("unenrolled configured scopes must fail startup");
    assert!(err.contains("ERR_M8_SERVICE_CONFIG"));

    // Partial enrollment (missing wire_b) must be rejected.
    let partial = BTreeMap::from([(wire_a.clone(), core_a.clone())]);
    let err = ensure_configured_scopes_enrolled(&configured, &partial)
        .expect_err("partially enrolled configured scopes must fail startup");
    assert!(err.contains("ERR_M8_SERVICE_CONFIG"));

    // All configured scopes enrolled must succeed.
    let full = BTreeMap::from([(wire_a, core_a), (wire_b, core_b)]);
    ensure_configured_scopes_enrolled(&configured, &full)
        .expect("fully enrolled configured scopes must pass");
}

#[test]
fn restart_and_dual_custodian_reconcile_without_collision() {
    let dir = std::env::temp_dir().join(format!("pqvcs-m8-gate-d1-restart-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let secret = [7u8; 32];
    let scope_digest = [9u8; 48];
    let key_bytes = [0x42u8; 32];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let recovery_store = SharedMemRecoveryStore::default();
    let commit_1 = sample_receipt(1, b"req-ok");
    let commit_2 = sample_receipt(2, b"req-after-restart");

    // Run 1: commit req-ok using two in-process custodians sharing one BackupCustodyService.
    {
        let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
        let service = Arc::new(BackupCustodyService::new(daemon));
        seed_test_floors(&service, &wire, scope_digest);

        let custodian_a =
            BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire.clone(), "svc-a".into());
        let custodian_b =
            BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire.clone(), "svc-b".into());
        assert_eq!(custodian_b.journal_head(&scope_digest).unwrap().sequence, 0);

        let mut coverage = CustodyBeforeAckCoverage {
            scope: scope_digest,
            recovery_store: recovery_store.clone(),
            custodian: custodian_a,
            floor_auth: AcceptFloorAuth,
            keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
            receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
            separation: test_separation(),
            key_version: 1,
            floors: SafetyFloors::zero(),
            last_acknowledgement: None,
            last_covered_receipt: None,
        };
        assert!(coverage.covers_commit(&commit_1).unwrap());
        assert_eq!(custodian_b.journal_head(&scope_digest).unwrap().sequence, 1);
    }

    // Run 2 (simulated restart): drop and reconstruct daemon, service, and coverage.
    {
        let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
        let service = Arc::new(BackupCustodyService::new(daemon));
        let custodian = BackupCustodyCoverageCustodian::new(
            Arc::clone(&service),
            wire.clone(),
            "svc-restarted".into(),
        );
        let mut coverage = CustodyBeforeAckCoverage {
            scope: scope_digest,
            recovery_store: recovery_store.clone(),
            custodian: custodian.clone(),
            floor_auth: AcceptFloorAuth,
            keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
            receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
            separation: test_separation(),
            key_version: 1,
            floors: SafetyFloors::zero(),
            last_acknowledgement: None,
            last_covered_receipt: None,
        };
        // Retry of req-ok after restart must succeed without JournalConflict or duplicate append.
        assert!(coverage.covers_commit(&commit_1).unwrap());
        assert_eq!(recovery_store.len(), 1);
        assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 1);

        // New commit after restart must succeed at seq=2 without retry-cache collision.
        assert!(coverage.covers_commit(&commit_2).unwrap());
        assert_eq!(recovery_store.len(), 2);
        assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 2);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mid_coverage_failure_reconciles_independent_copy_with_randomized_aead() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-m8-gate-d4-reconcile-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let secret = [7u8; 32];
    let scope_digest = [9u8; 48];
    let key_bytes = [0x55u8; 32];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
    let service = Arc::new(BackupCustodyService::new(daemon));
    seed_test_floors(&service, &wire, scope_digest);

    let recovery_store = SharedMemRecoveryStore::default();
    recovery_store
        .fail_next_append
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let custodian = BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
    let mut coverage = CustodyBeforeAckCoverage {
        scope: scope_digest,
        recovery_store: recovery_store.clone(),
        custodian: custodian.clone(),
        floor_auth: AcceptFloorAuth,
        keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
        receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
        separation: test_separation(),
        key_version: 1,
        floors: SafetyFloors::zero(),
        last_acknowledgement: None,
        last_covered_receipt: None,
    };

    let commit_1 = sample_receipt(1, b"req-crash-mid-coverage");
    let commit_other = sample_receipt(2, b"req-different");

    // Attempt 1: daemon persists seq=1 with randomized AES-GCM nonce, local append fails.
    assert!(!coverage.covers_commit(&commit_1).unwrap());
    assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 1);
    assert_eq!(recovery_store.len(), 0);

    // A different commit must NOT reconcile against commit_1's independent entry.
    assert!(!coverage.covers_commit(&commit_other).unwrap());
    assert_eq!(recovery_store.len(), 0);

    // Attempt 2: retrying commit_1 reconciles the existing independent seq=1 entry.
    assert!(coverage.covers_commit(&commit_1).unwrap());
    assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 1);
    assert_eq!(recovery_store.len(), 1);
    assert_eq!(
        custodian.journal_head(&scope_digest).unwrap(),
        recovery_store.clone().recovery_journal_head().unwrap()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn interleaved_and_post_restart_retries_do_not_append_duplicate_journal_entries() {
    let dir = std::env::temp_dir().join(format!("pqvcs-m8-gate-d5-dedup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let secret = [7u8; 32];
    let scope_digest = [9u8; 48];
    let key_bytes = [0x77u8; 32];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let recovery_store = SharedMemRecoveryStore::default();
    let commit_1 = sample_receipt(1, b"req-1");
    let commit_2 = sample_receipt(2, b"req-2");

    {
        let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
        let service = Arc::new(BackupCustodyService::new(daemon));
        seed_test_floors(&service, &wire, scope_digest);
        let custodian =
            BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire.clone(), "svc".into());
        let mut coverage = CustodyBeforeAckCoverage {
            scope: scope_digest,
            recovery_store: recovery_store.clone(),
            custodian: custodian.clone(),
            floor_auth: AcceptFloorAuth,
            keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
            receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
            separation: test_separation(),
            key_version: 1,
            floors: SafetyFloors::zero(),
            last_acknowledgement: None,
            last_covered_receipt: None,
        };

        assert!(coverage.covers_commit(&commit_1).unwrap());
        assert!(coverage.covers_commit(&commit_2).unwrap());
        assert_eq!(recovery_store.len(), 2);
        assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 2);

        // In-process interleaved retry of req-1 must NOT append seq=3.
        assert!(coverage.covers_commit(&commit_1).unwrap());
        assert_eq!(recovery_store.len(), 2);
        assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 2);
    }

    // Reconstruct after restart and retry req-1 again: heads must remain at seq=2.
    {
        let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
        let service = Arc::new(BackupCustodyService::new(daemon));
        let custodian =
            BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc-restarted".into());
        let mut coverage = CustodyBeforeAckCoverage {
            scope: scope_digest,
            recovery_store: recovery_store.clone(),
            custodian: custodian.clone(),
            floor_auth: AcceptFloorAuth,
            keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
            receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
            separation: test_separation(),
            key_version: 1,
            floors: SafetyFloors::zero(),
            last_acknowledgement: None,
            last_covered_receipt: None,
        };

        assert!(coverage.covers_commit(&commit_1).unwrap());
        assert_eq!(recovery_store.len(), 2);
        assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 2);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn indexed_digest_lookup_avoids_full_journal_scan_on_new_commits_and_retries() {
    let dir = std::env::temp_dir().join(format!("pqvcs-m8-digest-index-o1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let secret = [7u8; 32];
    let scope_digest = [9u8; 48];
    let key_bytes = [0x61u8; 32];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
    let service = Arc::new(BackupCustodyService::new(daemon));
    seed_test_floors(&service, &wire, scope_digest);
    let custodian = BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
    let recovery_store = SharedMemRecoveryStore::default();
    let decrypt_calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut coverage = CustodyBeforeAckCoverage {
        scope: scope_digest,
        recovery_store: recovery_store.clone(),
        custodian: custodian.clone(),
        floor_auth: AcceptFloorAuth,
        keys: CountingKeyCustody {
            inner: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
            decrypt_calls: Arc::clone(&decrypt_calls),
        },
        receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
        separation: test_separation(),
        key_version: 1,
        floors: SafetyFloors::zero(),
        last_acknowledgement: None,
        last_covered_receipt: None,
    };

    let commit_1 = sample_receipt(1, b"req-0001");
    assert!(coverage.covers_commit(&commit_1).unwrap());
    for seq in 2..=256u64 {
        let tag = format!("req-{seq:04}");
        let commit = sample_receipt(seq, tag.as_bytes());
        assert!(coverage.covers_commit(&commit).unwrap());
    }
    assert_eq!(recovery_store.len(), 256);

    // Measure a fresh commit (seq 257): must perform 1 digest lookup, 0 journal reads, 0 decryptions.
    recovery_store.reset_counters();
    decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
    let commit_257 = sample_receipt(257, b"req-0257");
    assert!(coverage.covers_commit(&commit_257).unwrap());
    assert_eq!(recovery_store.len(), 257);
    assert_eq!(recovery_store.digest_lookup_count(), 1);
    assert_eq!(recovery_store.read_call_count(), 0);
    assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Measure an interleaved retry of sequence 1: at most 2 single-entry reads and 1 decryption.
    recovery_store.reset_counters();
    decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(coverage.covers_commit(&commit_1).unwrap());
    assert_eq!(recovery_store.len(), 257);
    assert_eq!(recovery_store.digest_lookup_count(), 1);
    assert!(
        recovery_store.read_call_count() <= 2,
        "expected <= 2 single-entry reads, got {}",
        recovery_store.read_call_count()
    );
    assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Measure retry of the current head (seq 257): only 1 single-entry read and 1 decryption.
    recovery_store.reset_counters();
    decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(coverage.covers_commit(&commit_257).unwrap());
    assert_eq!(recovery_store.len(), 257);
    assert_eq!(recovery_store.digest_lookup_count(), 1);
    assert_eq!(recovery_store.read_call_count(), 1);
    assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_unindexed_journal_backfills_on_retry_then_resolves_in_o1() {
    let dir = std::env::temp_dir().join(format!("pqvcs-m8-digest-legacy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let secret = [7u8; 32];
    let scope_digest = [9u8; 48];
    let key_bytes = [0x62u8; 32];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
    let service = Arc::new(BackupCustodyService::new(daemon));
    seed_test_floors(&service, &wire, scope_digest);
    let custodian = BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
    let recovery_store = SharedMemRecoveryStore::default();
    let decrypt_calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut coverage = CustodyBeforeAckCoverage {
        scope: scope_digest,
        recovery_store: recovery_store.clone(),
        custodian: custodian.clone(),
        floor_auth: AcceptFloorAuth,
        keys: CountingKeyCustody {
            inner: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
            decrypt_calls: Arc::clone(&decrypt_calls),
        },
        receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
        separation: test_separation(),
        key_version: 1,
        floors: SafetyFloors::zero(),
        last_acknowledgement: None,
        last_covered_receipt: None,
    };

    let commit_1 = sample_receipt(1, b"legacy-1");
    let commit_5 = sample_receipt(5, b"legacy-5");
    for seq in 1..=10u64 {
        let tag = format!("legacy-{seq}");
        let commit = sample_receipt(seq, tag.as_bytes());
        assert!(coverage.covers_commit(&commit).unwrap());
    }
    assert_eq!(recovery_store.len(), 10);

    // Simulate upgrade from a pre-existing unindexed recovery journal.
    recovery_store.clear_digest_index();
    recovery_store.reset_counters();
    decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);

    // First retry of legacy entry 5 scans unindexed tail (10..=5) and backfills it.
    assert!(coverage.covers_commit(&commit_5).unwrap());
    assert_eq!(recovery_store.len(), 10);
    assert!(recovery_store.read_call_count() >= 1);

    // Subsequent retry of legacy entry 5 resolves in O(1) via the backfilled index.
    recovery_store.reset_counters();
    decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(coverage.covers_commit(&commit_5).unwrap());
    assert_eq!(recovery_store.digest_lookup_count(), 1);
    assert_eq!(recovery_store.read_call_count(), 2);
    assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Retrying legacy entry 1 scans only the remaining unindexed range (4..=1) and backfills to seq 1.
    recovery_store.reset_counters();
    decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(coverage.covers_commit(&commit_1).unwrap());
    assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 4);

    // Now lowest_indexed_sequence == Some(1), so a fresh commit performs 0 reads and 0 decryptions.
    recovery_store.reset_counters();
    decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
    let commit_11 = sample_receipt(11, b"post-upgrade-11");
    assert!(coverage.covers_commit(&commit_11).unwrap());
    assert_eq!(recovery_store.len(), 11);
    assert_eq!(recovery_store.digest_lookup_count(), 1);
    assert_eq!(recovery_store.read_call_count(), 0);
    assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tampered_digest_index_fails_closed() {
    let dir = std::env::temp_dir().join(format!("pqvcs-m8-digest-tamper-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let secret = [7u8; 32];
    let scope_digest = [9u8; 48];
    let key_bytes = [0x63u8; 32];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
    let service = Arc::new(BackupCustodyService::new(daemon));
    seed_test_floors(&service, &wire, scope_digest);
    let custodian = BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
    let recovery_store = SharedMemRecoveryStore::default();
    let mut coverage = CustodyBeforeAckCoverage {
        scope: scope_digest,
        recovery_store: recovery_store.clone(),
        custodian,
        floor_auth: AcceptFloorAuth,
        keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
        receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
        separation: test_separation(),
        key_version: 1,
        floors: SafetyFloors::zero(),
        last_acknowledgement: None,
        last_covered_receipt: None,
    };

    let commit_1 = sample_receipt(1, b"commit-1");
    let commit_2 = sample_receipt(2, b"commit-2");
    assert!(coverage.covers_commit(&commit_1).unwrap());
    assert!(coverage.covers_commit(&commit_2).unwrap());

    // Tamper index: point commit_1's digest to sequence 2 (wrong plaintext).
    let digest_1 = commit_coverage_digest(&commit_1);
    recovery_store.insert_digest_entry(digest_1, 2);
    assert!(!coverage.covers_commit(&commit_1).unwrap());

    // Tamper index: point commit_1's digest beyond local_head.sequence.
    recovery_store.insert_digest_entry(digest_1, 99);
    assert!(!coverage.covers_commit(&commit_1).unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n512_100_consecutive_commits_run_in_o1_with_zero_decryptions() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-m8-digest-bench-n512-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let secret = [7u8; 32];
    let scope_digest = [9u8; 48];
    let key_bytes = [0x64u8; 32];
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
    let service = Arc::new(BackupCustodyService::new(daemon));
    seed_test_floors(&service, &wire, scope_digest);
    let custodian = BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
    let recovery_store = SharedMemRecoveryStore::default();
    let decrypt_calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut coverage = CustodyBeforeAckCoverage {
        scope: scope_digest,
        recovery_store: recovery_store.clone(),
        custodian,
        floor_auth: AcceptFloorAuth,
        keys: CountingKeyCustody {
            inner: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
            decrypt_calls: Arc::clone(&decrypt_calls),
        },
        receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
        separation: test_separation(),
        key_version: 1,
        floors: SafetyFloors::zero(),
        last_acknowledgement: None,
        last_covered_receipt: None,
    };

    // Seed N = 512 existing journal entries.
    for seq in 1..=512u64 {
        let tag = format!("seed-{seq:04}");
        let commit = sample_receipt(seq, tag.as_bytes());
        assert!(coverage.covers_commit(&commit).unwrap());
    }
    assert_eq!(recovery_store.len(), 512);

    // Measure 100 consecutive commits starting at N = 512.
    recovery_store.reset_counters();
    decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
    let started = std::time::Instant::now();
    for seq in 513..=612u64 {
        let tag = format!("bench-{seq:04}");
        let commit = sample_receipt(seq, tag.as_bytes());
        assert!(coverage.covers_commit(&commit).unwrap());
    }
    let elapsed = started.elapsed();

    assert_eq!(recovery_store.len(), 612);
    assert_eq!(recovery_store.digest_lookup_count(), 100);
    assert_eq!(recovery_store.read_call_count(), 0);
    assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    eprintln!(
        "BENCH_N512_100_COMMITS: elapsed_ms={:.2} digest_lookups=100 journal_reads=0 decryptions=0",
        elapsed.as_secs_f64() * 1000.0
    );

    let _ = fs::remove_dir_all(&dir);
}
