//! Concurrency regression tests for scoped lock striping across the backup
//! custody, telemetry, and witness operator daemons.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use pqvcs_hosted_net::{HostedRequest, HostedScope, PeerRole, ServiceHandler, TransportError};
use pqvcs_hosted_service::daemon_backup::{
    encode_bytes_field as b_bytes, encode_key_field as b_key, encode_request as b_req,
    encode_u64_field as b_u64, BackupCustodyDaemon, BackupCustodyReceiptVerifier,
    BackupCustodyService, ACTION_APPEND_JOURNAL, ACTION_JOURNAL_HEAD, ACTION_PUT_FLOORS,
    ACTION_PUT_KEY, ACTION_PUT_SNAPSHOT, ACTION_RESTORE_VERIFY, BACKUP_RESPONSE_TAG,
};
use pqvcs_hosted_service::daemon_config::hex_encode;
use pqvcs_hosted_service::daemon_telemetry::{
    encode_bytes_field as t_bytes, encode_key_field as t_key, encode_observation,
    encode_request as t_req, encode_u64_field as t_u64, TelemetryDaemon, TelemetryService,
    ACTION_APPEND_AUDIT, ACTION_CHECKPOINT_AUDIT, ACTION_EMIT_OBSERVATION, ACTION_READ_STATUS,
    TELEMETRY_RESPONSE_TAG,
};
use pqvcs_hosted_service::daemon_witness::{
    WitnessOperatorDaemon, WitnessOperatorService, WITNESS_ROTATION_TAG, WITNESS_STATUS_TAG,
};
use pqvcs_hosted_service::ingress::canonical_scope_digest;
use pqvcs_hosted_service::operators::{OperatorNoteComponent, OperatorWitnessChallenge};
use pqvcs_hosted_store::custody::CoverageReceiptVerifier;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_server_foundation::rec_codec::{put_b, Reader};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted_ops::hosted_operations::{
    AlertSeverity, AuditAction, AuditOutcome, Deployment, MetricObservation, MetricPhase,
    MetricValue, OperationOutcome, OperationsObservation, ServiceOperation,
};
use pqvcs_wire::sha384;

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqvcs-concurrency-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_scope(id: u8) -> (HostedScope, [u8; 48]) {
    let wire = HostedScope::new(
        [id; 16],
        [id; 16],
        [id; 16],
        [id; 16],
        format!("scope-{id}"),
    )
    .unwrap();
    let digest = canonical_scope_digest(&wire);
    (wire, digest)
}

fn count_files(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_file())
        .count()
}

#[test]
fn backup_restore_verify_in_scope_a_does_not_block_scope_b_and_attestation_is_unlocked() {
    let dir = test_dir("backup");
    let secret = [7u8; 32];
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).unwrap();
    let service = Arc::new(BackupCustodyService::new(daemon));

    let (scope_a, digest_a) = make_scope(1);
    // Pick a scope B guaranteed to hash to a different lock stripe than scope A.
    let (scope_b, digest_b) = (2u8..=200)
        .map(make_scope)
        .find(|(_, d)| (d[0] & 127) != (digest_a[0] & 127))
        .expect("distinct stripe scope");

    let snap_id = [9u8; 48];
    let journal_len = 64u64;

    // Seed scope A with key, snapshot, 64 journal entries, and safety floors.
    service
        .handle_authenticated(
            PeerRole::Client,
            "tenant-a",
            HostedRequest {
                scope: scope_a.clone(),
                operation: "archive".into(),
                request_id: b"seed-key".to_vec(),
                expected_revision: 0,
                payload: b_req(ACTION_PUT_KEY, |out| {
                    b_key(out, &digest_a);
                    b_u64(out, 1);
                    b_bytes(out, &[3u8; 32]);
                }),
            },
        )
        .unwrap();
    service
        .handle_authenticated(
            PeerRole::Client,
            "tenant-a",
            HostedRequest {
                scope: scope_a.clone(),
                operation: "archive".into(),
                request_id: b"seed-snap".to_vec(),
                expected_revision: 0,
                payload: b_req(ACTION_PUT_SNAPSHOT, |out| {
                    b_key(out, &digest_a);
                    b_key(out, &snap_id);
                    b_u64(out, 1);
                    b_u64(out, 1);
                    b_bytes(out, &vec![0xAA; 8192]);
                }),
            },
        )
        .unwrap();
    let mut prior_a = [0u8; 48];
    for seq in 1..=journal_len {
        let entry = vec![seq as u8; 8192];
        let next_prior = sha384(&entry);
        service
            .handle_authenticated(
                PeerRole::Client,
                "tenant-a",
                HostedRequest {
                    scope: scope_a.clone(),
                    operation: "archive".into(),
                    request_id: format!("seed-j-{seq}").into_bytes(),
                    expected_revision: 0,
                    payload: b_req(ACTION_APPEND_JOURNAL, |out| {
                        b_key(out, &digest_a);
                        b_u64(out, seq);
                        b_key(out, &prior_a);
                        b_bytes(out, &entry);
                    }),
                },
            )
            .unwrap();
        prior_a = next_prior;
    }
    service
        .handle_authenticated(
            PeerRole::Client,
            "tenant-a",
            HostedRequest {
                scope: scope_a.clone(),
                operation: "archive".into(),
                request_id: b"seed-floors".to_vec(),
                expected_revision: 0,
                payload: b_req(ACTION_PUT_FLOORS, |out| {
                    b_key(out, &digest_a);
                    b_u64(out, 1);
                    b_bytes(out, b"floors-v1");
                }),
            },
        )
        .unwrap();

    let barrier = Arc::new(Barrier::new(3));
    let restore_done = Arc::new(AtomicBool::new(false));
    let scope_b_ops_while_restoring = Arc::new(AtomicUsize::new(0));

    // Thread 1: repeatedly run heavy restore_verify on scope A.
    let svc_a = Arc::clone(&service);
    let bar_a = Arc::clone(&barrier);
    let done_a = Arc::clone(&restore_done);
    let sc_a = scope_a.clone();
    let t_restore = thread::spawn(move || {
        bar_a.wait();
        for i in 0..12u64 {
            let resp = svc_a
                .handle_authenticated(
                    PeerRole::Client,
                    "tenant-a",
                    HostedRequest {
                        scope: sc_a.clone(),
                        operation: "restore".into(),
                        request_id: format!("rv-{i}").into_bytes(),
                        expected_revision: 0,
                        payload: b_req(ACTION_RESTORE_VERIFY, |out| {
                            b_key(out, &digest_a);
                            b_key(out, &snap_id);
                            b_u64(out, journal_len);
                        }),
                    },
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
        }
        done_a.store(true, Ordering::Release);
    });

    // Thread 2: concurrently append journal entries and read journal head in scope B.
    let svc_b = Arc::clone(&service);
    let bar_b = Arc::clone(&barrier);
    let done_b = Arc::clone(&restore_done);
    let ops_b = Arc::clone(&scope_b_ops_while_restoring);
    let sc_b = scope_b.clone();
    let t_scope_b = thread::spawn(move || {
        bar_b.wait();
        let mut prior_b = [0u8; 48];
        for seq in 1..=8u64 {
            let entry = format!("scope-b-entry-{seq}").into_bytes();
            let next_prior = sha384(&entry);
            let append_resp = svc_b
                .handle_authenticated(
                    PeerRole::Client,
                    "tenant-b",
                    HostedRequest {
                        scope: sc_b.clone(),
                        operation: "archive".into(),
                        request_id: format!("b-append-{seq}").into_bytes(),
                        expected_revision: 0,
                        payload: b_req(ACTION_APPEND_JOURNAL, |out| {
                            b_key(out, &digest_b);
                            b_u64(out, seq);
                            b_key(out, &prior_b);
                            b_bytes(out, &entry);
                        }),
                    },
                )
                .unwrap();
            assert_eq!(append_resp.outcome, "host-accepted");
            prior_b = next_prior;

            let head_resp = svc_b
                .handle_authenticated(
                    PeerRole::Client,
                    "tenant-b",
                    HostedRequest {
                        scope: sc_b.clone(),
                        operation: "status".into(),
                        request_id: format!("b-head-{seq}").into_bytes(),
                        expected_revision: 0,
                        payload: b_req(ACTION_JOURNAL_HEAD, |out| {
                            b_key(out, &digest_b);
                        }),
                    },
                )
                .unwrap();
            assert_eq!(head_resp.outcome, "host-accepted");
            let mut reader = Reader::new(&head_resp.result);
            reader.tag(BACKUP_RESPONSE_TAG).unwrap();
            assert_eq!(reader.u64().unwrap(), ACTION_JOURNAL_HEAD);
            assert_eq!(reader.u64().unwrap(), seq);

            if !done_b.load(Ordering::Acquire) {
                ops_b.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    // Thread 3: concurrently run unlocked attest_coverage_statement calls.
    let svc_c = Arc::clone(&service);
    let bar_c = Arc::clone(&barrier);
    let verifier = BackupCustodyReceiptVerifier::new(&secret).unwrap();
    let t_attest = thread::spawn(move || {
        bar_c.wait();
        for i in 0..32u64 {
            let stmt = format!("coverage-statement-{i}").into_bytes();
            let receipt = svc_c.attest_coverage_statement(&stmt).unwrap();
            assert!(verifier.verify_coverage_receipt(&stmt, &receipt));
        }
    });

    t_restore.join().unwrap();
    t_scope_b.join().unwrap();
    t_attest.join().unwrap();

    assert!(
        scope_b_ops_while_restoring.load(Ordering::Relaxed) > 0,
        "scope B operations should make progress concurrently while scope A runs restore_verify"
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn telemetry_status_creates_no_retries_and_runs_concurrently_with_audit_and_spool() {
    let dir = test_dir("telemetry");
    let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
    let service = Arc::new(TelemetryService::new(daemon));
    let retries_dir = dir.join("retries");

    let (scope_a, digest_a) = make_scope(10);
    let (scope_b, digest_b) = (11u8..=200)
        .map(make_scope)
        .find(|(_, d)| (d[0] & 127) != (digest_a[0] & 127))
        .expect("distinct stripe scope");

    // Initial ACTION_READ_STATUS calls must create zero files under retries/.
    let status_payload = t_req(ACTION_READ_STATUS, |_| {});
    for i in 0..5u64 {
        let resp = service
            .handle_authenticated(
                PeerRole::Client,
                "tenant-a",
                HostedRequest {
                    scope: scope_a.clone(),
                    operation: "status".into(),
                    request_id: format!("pre-status-{i}").into_bytes(),
                    expected_revision: 0,
                    payload: status_payload.clone(),
                },
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }
    assert_eq!(
        count_files(&retries_dir),
        0,
        "ACTION_READ_STATUS must not create any files under retries/"
    );

    let barrier = Arc::new(Barrier::new(4));
    let status_reads = Arc::new(AtomicUsize::new(0));

    // Thread 1 & 2: append 12 audit events + 1 checkpoint on scope A and scope B in parallel.
    let spawn_audit_worker = |scope: HostedScope, digest: [u8; 48], tenant: &'static str| {
        let svc = Arc::clone(&service);
        let bar = Arc::clone(&barrier);
        thread::spawn(move || {
            bar.wait();
            for seq in 1..=12u64 {
                let payload = t_req(ACTION_APPEND_AUDIT, |out| {
                    t_key(out, &digest);
                    let _ = put_b(out, &[1u8; 16]);
                    t_key(out, &[seq as u8; 48]);
                    t_u64(out, AuditAction::Archive.code());
                    t_key(out, &[4u8; 48]);
                    t_u64(out, seq);
                    t_u64(out, AuditOutcome::Accepted.code());
                    t_u64(out, 1_000 + seq);
                });
                let resp = svc
                    .handle_authenticated(
                        PeerRole::Client,
                        tenant,
                        HostedRequest {
                            scope: scope.clone(),
                            operation: "archive".into(),
                            request_id: format!("{tenant}-audit-{seq}").into_bytes(),
                            expected_revision: 0,
                            payload,
                        },
                    )
                    .unwrap();
                assert_eq!(resp.outcome, "host-accepted");
            }
            let cp = t_req(ACTION_CHECKPOINT_AUDIT, |out| {
                t_key(out, &digest);
                t_u64(out, 1_100);
            });
            let cp_resp = svc
                .handle_authenticated(
                    PeerRole::Client,
                    tenant,
                    HostedRequest {
                        scope,
                        operation: "audit-read".into(),
                        request_id: format!("{tenant}-checkpoint").into_bytes(),
                        expected_revision: 0,
                        payload: cp,
                    },
                )
                .unwrap();
            assert_eq!(cp_resp.outcome, "host-accepted");
        })
    };

    let t_audit_a = spawn_audit_worker(scope_a.clone(), digest_a, "tenant-a");
    let t_audit_b = spawn_audit_worker(scope_b.clone(), digest_b, "tenant-b");

    // Thread 3: emit 16 observations to telemetry.spool concurrently.
    let svc_obs = Arc::clone(&service);
    let bar_obs = Arc::clone(&barrier);
    let sc_obs = scope_a.clone();
    let t_obs = thread::spawn(move || {
        let obs = OperationsObservation::Metric(MetricObservation {
            operation: ServiceOperation::Archive,
            phase: MetricPhase::Storage,
            result: OperationOutcome::HostAccepted,
            deployment: Deployment::Active,
            severity: AlertSeverity::None,
            value: MetricValue::DurationMs(12),
            time_ms: 500,
        });
        let encoded = encode_observation(&obs).unwrap();
        let payload = t_req(ACTION_EMIT_OBSERVATION, |out| t_bytes(out, &encoded));
        bar_obs.wait();
        for seq in 1..=16u64 {
            let resp = svc_obs
                .handle_authenticated(
                    PeerRole::Client,
                    "tenant-a",
                    HostedRequest {
                        scope: sc_obs.clone(),
                        operation: "status".into(),
                        request_id: format!("obs-{seq}").into_bytes(),
                        expected_revision: 0,
                        payload: payload.clone(),
                    },
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
        }
    });

    // Thread 4: poll ACTION_READ_STATUS concurrently with audit appends and spool writes.
    let svc_st = Arc::clone(&service);
    let bar_st = Arc::clone(&barrier);
    let sc_st = scope_a.clone();
    let st_count = Arc::clone(&status_reads);
    let t_status = thread::spawn(move || {
        bar_st.wait();
        let mut last_events = 0u64;
        for seq in 1..=40u64 {
            let resp = svc_st
                .handle_authenticated(
                    PeerRole::Client,
                    "tenant-a",
                    HostedRequest {
                        scope: sc_st.clone(),
                        operation: "status".into(),
                        request_id: format!("status-poll-{seq}").into_bytes(),
                        expected_revision: 0,
                        payload: status_payload.clone(),
                    },
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
            let mut reader = Reader::new(&resp.result);
            reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
            assert_eq!(reader.u64().unwrap(), ACTION_READ_STATUS);
            let _telemetry_bytes = reader.u64().unwrap();
            let _scopes = reader.u64().unwrap();
            let audit_events = reader.u64().unwrap();
            assert!(
                audit_events >= last_events,
                "audit_events must be monotonic across concurrent status reads"
            );
            last_events = audit_events;
            st_count.fetch_add(1, Ordering::Relaxed);
        }
    });

    t_audit_a.join().unwrap();
    t_audit_b.join().unwrap();
    t_obs.join().unwrap();
    t_status.join().unwrap();

    assert_eq!(status_reads.load(Ordering::Relaxed), 40);

    // Exactly 13 + 13 + 16 = 42 mutating requests should have retry files;
    // the 45 ACTION_READ_STATUS requests must have created 0 retry files.
    assert_eq!(count_files(&retries_dir), 42);

    // Verify both audit chains replay cleanly.
    let verifier = TelemetryDaemon::new(dir.clone()).unwrap();
    assert_eq!(
        verifier.read_audit_chain(&digest_a).unwrap().event_count(),
        12
    );
    assert_eq!(
        verifier.read_audit_chain(&digest_b).unwrap().event_count(),
        12
    );

    // Verify telemetry.spool contains exactly 16 intact length-prefixed frames.
    let spool = fs::read(dir.join("telemetry.spool")).unwrap();
    let mut cursor = 0usize;
    let mut frame_count = 0usize;
    while cursor < spool.len() {
        let len_bytes: [u8; 8] = spool[cursor..cursor + 8].try_into().unwrap();
        let len = u64::from_le_bytes(len_bytes) as usize;
        cursor += 8;
        assert!(cursor + len <= spool.len(), "spool frame truncated");
        cursor += len;
        frame_count += 1;
    }
    assert_eq!(frame_count, 16);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn witness_submit_runs_concurrently_while_conflicts_and_rotations_stay_atomic() {
    let dir = test_dir("witness");
    let mut cfg = format!("witness.operator_id = {}\n", hex_encode(&[7u8; 16]));
    for epoch in 0..=2u64 {
        let (_pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let key_path = dir.join(format!("e{epoch}.key"));
        fs::write(&key_path, secret.to_text().unwrap().as_str()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        cfg.push_str(&format!(
            "witness.epoch.{epoch}.roster_digest = {}\n",
            hex_encode(&[(epoch as u8) + 1; 48])
        ));
        cfg.push_str(&format!("witness.epoch.{epoch}.key.1.label = k{epoch}\n"));
        cfg.push_str(&format!(
            "witness.epoch.{epoch}.key.1.secret_file = e{epoch}.key\n"
        ));
    }
    let cfg_path = dir.join("witness.conf");
    fs::write(&cfg_path, cfg).unwrap();

    let daemon = WitnessOperatorDaemon::load(
        &cfg_path,
        "WITNESS-01".into(),
        "custody".into(),
        "domain".into(),
        dir.join("state"),
    )
    .unwrap();
    let service = Arc::new(WitnessOperatorService::new(daemon));
    let (scope, _) = make_scope(1);

    // Phase 1: 4 concurrent workers submit distinct witness-submit challenges in parallel.
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for worker in 0..4u8 {
        let svc = Arc::clone(&service);
        let bar = Arc::clone(&barrier);
        let sc = scope.clone();
        handles.push(thread::spawn(move || {
            bar.wait();
            for seq in 0..8u64 {
                let challenge = OperatorWitnessChallenge {
                    request_digest: [worker + 1; 48],
                    roster_epoch: 0,
                    roster_digest: [1u8; 48],
                    note_text: format!("parallel-note-{worker}-{seq}\n").into_bytes(),
                    strict_head_count: 0,
                    service_time: TimeIntervalMs::new(100, 200).unwrap(),
                };
                let resp = svc
                    .handle_authenticated(
                        PeerRole::Operator,
                        "op",
                        HostedRequest {
                            scope: sc.clone(),
                            operation: "witness-submit".into(),
                            request_id: format!("par-{worker}-{seq}").into_bytes(),
                            expected_revision: 0,
                            payload: challenge.encode_vec().unwrap(),
                        },
                    )
                    .unwrap();
                assert_eq!(resp.outcome, "host-accepted");
                let component = OperatorNoteComponent::decode_vec(&resp.result).unwrap();
                assert_eq!(component.roster_epoch, 0);
                assert_eq!(component.signatures.len(), 1);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Phase 2: Concurrent duplicate request_id with conflicting payloads must
    // accept exactly one and reject all others with ERR_M8_WITNESS_REQUEST_CONFLICT.
    let conflict_barrier = Arc::new(Barrier::new(4));
    let accepted = Arc::new(AtomicUsize::new(0));
    let conflicts = Arc::new(AtomicUsize::new(0));
    let mut conflict_handles = Vec::new();
    for worker in 0..4u8 {
        let svc = Arc::clone(&service);
        let bar = Arc::clone(&conflict_barrier);
        let sc = scope.clone();
        let acc = Arc::clone(&accepted);
        let conf = Arc::clone(&conflicts);
        conflict_handles.push(thread::spawn(move || {
            let challenge = OperatorWitnessChallenge {
                request_digest: [worker + 10; 48],
                roster_epoch: 0,
                roster_digest: [1u8; 48],
                note_text: format!("conflict-note-{worker}\n").into_bytes(),
                strict_head_count: 0,
                service_time: TimeIntervalMs::new(100, 200).unwrap(),
            };
            let payload = challenge.encode_vec().unwrap();
            bar.wait();
            match svc.handle_authenticated(
                PeerRole::Operator,
                "op",
                HostedRequest {
                    scope: sc,
                    operation: "witness-submit".into(),
                    request_id: b"shared-conflict-id".to_vec(),
                    expected_revision: 0,
                    payload,
                },
            ) {
                Ok(resp) => {
                    assert_eq!(resp.outcome, "host-accepted");
                    acc.fetch_add(1, Ordering::Relaxed);
                }
                Err(TransportError::Rejected(code)) => {
                    assert_eq!(code, "ERR_M8_WITNESS_REQUEST_CONFLICT");
                    conf.fetch_add(1, Ordering::Relaxed);
                }
                Err(other) => panic!("unexpected conflict error: {other:?}"),
            }
        }));
    }
    for h in conflict_handles {
        h.join().unwrap();
    }
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
    assert_eq!(conflicts.load(Ordering::Relaxed), 3);

    // Phase 3: Concurrent status reads and signing alongside atomic epoch rotation (0 -> 1).
    let rot_barrier = Arc::new(Barrier::new(3));
    let svc_rot = Arc::clone(&service);
    let bar_rot = Arc::clone(&rot_barrier);
    let sc_rot = scope.clone();
    let t_rotate = thread::spawn(move || {
        let payload = WitnessOperatorDaemon::encode_rotation_request(1, 42, [0x55; 48], [0; 48]);
        bar_rot.wait();
        let resp = svc_rot
            .handle_authenticated(
                PeerRole::Operator,
                "op",
                HostedRequest {
                    scope: sc_rot,
                    operation: "witness-status".into(),
                    request_id: b"rotate-to-1".to_vec(),
                    expected_revision: 0,
                    payload,
                },
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
        let mut reader = Reader::new(&resp.result);
        reader.tag(WITNESS_ROTATION_TAG).unwrap();
        assert_eq!(reader.u64().unwrap(), 1);
        reader.k().unwrap()
    });

    let svc_status = Arc::clone(&service);
    let bar_status = Arc::clone(&rot_barrier);
    let sc_status = scope.clone();
    let t_status = thread::spawn(move || {
        bar_status.wait();
        let mut observations = Vec::new();
        for seq in 0..30u64 {
            let resp = svc_status
                .handle_authenticated(
                    PeerRole::Operator,
                    "op",
                    HostedRequest {
                        scope: sc_status.clone(),
                        operation: "witness-status".into(),
                        request_id: format!("st-{seq}").into_bytes(),
                        expected_revision: 0,
                        payload: Vec::new(),
                    },
                )
                .unwrap();
            let mut reader = Reader::new(&resp.result);
            reader.tag(WITNESS_STATUS_TAG).unwrap();
            let _op = reader.b().unwrap();
            let epoch = reader.u64().unwrap();
            let _logical = reader.b().unwrap();
            let _custody = reader.b().unwrap();
            let _domain = reader.b().unwrap();
            let floor = reader.k().unwrap();
            observations.push((epoch, floor));
        }
        observations
    });

    let svc_sign = Arc::clone(&service);
    let bar_sign = Arc::clone(&rot_barrier);
    let sc_sign = scope.clone();
    let t_sign = thread::spawn(move || {
        bar_sign.wait();
        for seq in 0..10u64 {
            let challenge = OperatorWitnessChallenge {
                request_digest: [0x33; 48],
                roster_epoch: 0,
                roster_digest: [1u8; 48],
                note_text: format!("race-e0-{seq}\n").into_bytes(),
                strict_head_count: 0,
                service_time: TimeIntervalMs::new(100, 200).unwrap(),
            };
            match svc_sign.handle_authenticated(
                PeerRole::Operator,
                "op",
                HostedRequest {
                    scope: sc_sign.clone(),
                    operation: "witness-submit".into(),
                    request_id: format!("race-e0-{seq}").into_bytes(),
                    expected_revision: 0,
                    payload: challenge.encode_vec().unwrap(),
                },
            ) {
                Ok(resp) => assert_eq!(resp.outcome, "host-accepted"),
                Err(TransportError::Rejected(code)) => {
                    assert_eq!(code, "ERR_M8_WITNESS_EPOCH_MISMATCH");
                }
                Err(other) => panic!("unexpected signing error during rotation: {other:?}"),
            }
        }
    });

    let new_floor = t_rotate.join().unwrap();
    let observations = t_status.join().unwrap();
    t_sign.join().unwrap();

    assert_eq!(service.active_epoch(), 1);
    for (epoch, floor) in observations {
        match epoch {
            0 => assert_eq!(floor, [0; 48]),
            1 => assert_eq!(floor, new_floor),
            other => panic!("unexpected epoch observed: {other}"),
        }
    }

    // Epoch 1 signing succeeds immediately after rotation.
    let e1_challenge = OperatorWitnessChallenge {
        request_digest: [0x44; 48],
        roster_epoch: 1,
        roster_digest: [2u8; 48],
        note_text: b"post-rotation-e1\n".to_vec(),
        strict_head_count: 0,
        service_time: TimeIntervalMs::new(200, 300).unwrap(),
    };
    let e1_resp = service
        .handle_authenticated(
            PeerRole::Operator,
            "op",
            HostedRequest {
                scope,
                operation: "witness-submit".into(),
                request_id: b"post-rot-1".to_vec(),
                expected_revision: 0,
                payload: e1_challenge.encode_vec().unwrap(),
            },
        )
        .unwrap();
    assert_eq!(e1_resp.outcome, "host-accepted");

    let _ = fs::remove_dir_all(dir);
}
