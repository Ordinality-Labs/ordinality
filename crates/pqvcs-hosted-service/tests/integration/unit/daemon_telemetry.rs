use pqvcs_hosted_net::{HostedRequest, TransportError};
use pqvcs_hosted_service::daemon_config::{write_immutable, write_private_atomic};
use pqvcs_hosted_service::ingress::canonical_scope_digest;
use pqvcs_server_foundation::rec_codec::{put_b, Reader};
use pqvcs_server_hosted_ops::hosted_operations::{
    verify_audit_checkpoint, AlertSeverity, AuditAction, AuditChain, AuditEventFact, AuditOutcome,
    Deployment, MetricObservation, MetricPhase, MetricValue, OperationOutcome,
    OperationsObservation, ServiceOperation,
};
use pqvcs_wire::sha384;

use std::fs;

use pqvcs_hosted_service::daemon_telemetry::{
    decode_observation, encode_bytes_field, encode_key_field, encode_observation, encode_request,
    encode_u64_field, rejected, AuditHead, TelemetryDaemon, ACTION_APPEND_AUDIT,
    ACTION_CHECKPOINT_AUDIT, ACTION_EMIT_OBSERVATION, ACTION_READ_STATUS, TELEMETRY_RESPONSE_TAG,
};

#[test]
fn metric_observation_round_trips_and_validates_fixed_shape() {
    let observation = OperationsObservation::Metric(MetricObservation {
        operation: ServiceOperation::Archive,
        phase: MetricPhase::Storage,
        result: OperationOutcome::HostAccepted,
        deployment: Deployment::Active,
        severity: AlertSeverity::None,
        value: MetricValue::DurationMs(7),
        time_ms: 100,
    });
    let encoded = encode_observation(&observation).unwrap();
    assert_eq!(decode_observation(&encoded).unwrap(), observation);
    let mut trailing = encoded;
    trailing.push(0);
    assert!(decode_observation(&trailing).is_err());
}

#[test]
fn audit_chain_persists_and_checkpoint_verifies() {
    let dir = std::env::temp_dir().join(format!("pqvcs-telemetry-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
    let scope = [1; 48];
    let payload = encode_request(ACTION_APPEND_AUDIT, |out| {
        encode_key_field(out, &scope);
        let _ = put_b(out, &[2; 16]);
        encode_key_field(out, &[3; 48]);
        encode_u64_field(out, AuditAction::Archive.code());
        encode_key_field(out, &[4; 48]);
        encode_u64_field(out, 1);
        encode_u64_field(out, AuditOutcome::Accepted.code());
        encode_u64_field(out, 100);
    });
    let response = daemon.dispatch(&payload, &scope).unwrap();
    assert!(response.starts_with(TELEMETRY_RESPONSE_TAG));
    let checkpoint = encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 100);
    });
    assert!(daemon.dispatch(&checkpoint, &scope).is_ok());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn mismatched_audit_payload_scope_is_denied_before_storage_or_retry() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-telemetry-scope-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
    let scope_a =
        pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "scope-a").unwrap();
    let scope_b =
        pqvcs_hosted_net::HostedScope::new([2; 16], [2; 16], [2; 16], [2; 16], "scope-b").unwrap();
    let digest_a = canonical_scope_digest(&scope_a);
    let digest_b = canonical_scope_digest(&scope_b);
    assert_ne!(digest_a, digest_b);

    let append_b = encode_request(ACTION_APPEND_AUDIT, |out| {
        encode_key_field(out, &digest_b);
        let _ = put_b(out, &[2; 16]);
        encode_key_field(out, &[3; 48]);
        encode_u64_field(out, AuditAction::Archive.code());
        encode_key_field(out, &[4; 48]);
        encode_u64_field(out, 1);
        encode_u64_field(out, AuditOutcome::Accepted.code());
        encode_u64_field(out, 100);
    });
    let accepted_b = daemon
        .handle_request(
            "tenant-b",
            &HostedRequest {
                scope: scope_b.clone(),
                operation: "archive".into(),
                request_id: b"shared-audit-req".to_vec(),
                expected_revision: 0,
                payload: append_b.clone(),
            },
        )
        .unwrap();
    assert_eq!(accepted_b.outcome, "host-accepted");

    // Tenant A using the same request_id on Scope A succeeds (retry key is namespaced).
    let append_a = encode_request(ACTION_APPEND_AUDIT, |out| {
        encode_key_field(out, &digest_a);
        let _ = put_b(out, &[5; 16]);
        encode_key_field(out, &[6; 48]);
        encode_u64_field(out, AuditAction::Archive.code());
        encode_key_field(out, &[7; 48]);
        encode_u64_field(out, 1);
        encode_u64_field(out, AuditOutcome::Accepted.code());
        encode_u64_field(out, 100);
    });
    let accepted_a = daemon
        .handle_request(
            "tenant-a",
            &HostedRequest {
                scope: scope_a.clone(),
                operation: "archive".into(),
                request_id: b"shared-audit-req".to_vec(),
                expected_revision: 0,
                payload: append_a,
            },
        )
        .unwrap();
    assert_eq!(accepted_a.outcome, "host-accepted");

    // Cross-scope append and checkpoint from tenant-a (authenticated with Scope A, targeting Scope B)
    // must both return ScopeDenied before retry lookup or storage access.
    let checkpoint_b = encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
        encode_key_field(out, &digest_b);
        encode_u64_field(out, 100);
    });
    for (req_id, payload) in [
        (b"cross-append".as_slice(), append_b.clone()),
        (b"shared-audit-req".as_slice(), append_b),
        (b"cross-checkpoint".as_slice(), checkpoint_b.clone()),
        (b"shared-audit-req".as_slice(), checkpoint_b),
    ] {
        let err = daemon
            .handle_request(
                "tenant-a",
                &HostedRequest {
                    scope: scope_a.clone(),
                    operation: "archive".into(),
                    request_id: req_id.to_vec(),
                    expected_revision: 0,
                    payload,
                },
            )
            .unwrap_err();
        assert_eq!(err, TransportError::ScopeDenied);
    }
    assert!(
        !daemon
            .retry_path(&TelemetryDaemon::retry_key(
                "tenant-a",
                &digest_a,
                b"cross-append"
            ))
            .exists(),
        "mismatched audit request must not write retry cache"
    );
    // Scope B's audit chain remains untouched (count == 1).
    assert_eq!(daemon.read_audit_chain(&digest_b).unwrap().event_count(), 1);
    let _ = fs::remove_dir_all(dir);
}

fn encode_append_request(scope: &[u8; 48], revision: u64, time_ms: u64) -> Vec<u8> {
    encode_request(ACTION_APPEND_AUDIT, |out| {
        encode_key_field(out, scope);
        let _ = put_b(out, &[2; 16]);
        encode_key_field(out, &[3; 48]);
        encode_u64_field(out, AuditAction::Archive.code());
        encode_key_field(out, &[4; 48]);
        encode_u64_field(out, revision);
        encode_u64_field(out, AuditOutcome::Accepted.code());
        encode_u64_field(out, time_ms);
    })
}

fn encode_checkpoint_request(scope: &[u8; 48], checkpoint_time_ms: u64) -> Vec<u8> {
    encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
        encode_key_field(out, scope);
        encode_u64_field(out, checkpoint_time_ms);
    })
}

#[test]
fn multi_event_append_and_checkpoint_pass_full_replay_verification() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-telemetry-multi-event-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
    let scope = [11u8; 48];

    for i in 1..=5u64 {
        let response = daemon
            .dispatch(&encode_append_request(&scope, i, 1_000 + i * 10), &scope)
            .unwrap();
        let mut reader = Reader::new(&response);
        reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
        assert_eq!(reader.u64().unwrap(), ACTION_APPEND_AUDIT);
        let _digest = reader.k().unwrap();
        let _payload = reader.b().unwrap();
        assert_eq!(reader.u64().unwrap(), i);
        assert_eq!(reader.pos(), response.len());
    }

    let cp_response = daemon
        .dispatch(&encode_checkpoint_request(&scope, 1_100), &scope)
        .unwrap();
    let mut reader = Reader::new(&cp_response);
    reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
    assert_eq!(reader.u64().unwrap(), ACTION_CHECKPOINT_AUDIT);
    let cp_digest = reader.k().unwrap();
    let cp_payload = reader.b().unwrap().bytes.to_vec();
    assert_eq!(reader.pos(), cp_response.len());

    let checkpoint =
        pqvcs_server_hosted_ops::hosted_operations::AuditCheckpoint::decode(&cp_payload).unwrap();
    assert_eq!(checkpoint.digest(), &cp_digest);
    assert_eq!(checkpoint.event_count(), 5);

    let replayed = daemon.read_audit_chain(&scope).unwrap();
    assert_eq!(replayed.event_count(), 5);
    assert_eq!(replayed.last_time_ms(), 1_050);
    verify_audit_checkpoint(&replayed, &checkpoint).unwrap();

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn head_and_tip_tampering_are_rejected_on_append_and_checkpoint() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-telemetry-tamper-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
    let scope = [22u8; 48];

    // Missing head fails checkpoint with ERR_M7_AUDIT_UNAVAILABLE.
    assert_eq!(
        daemon
            .dispatch(&encode_checkpoint_request(&scope, 1_000), &scope)
            .unwrap_err(),
        rejected("ERR_M7_AUDIT_UNAVAILABLE")
    );

    daemon
        .dispatch(&encode_append_request(&scope, 1, 1_000), &scope)
        .unwrap();
    daemon
        .dispatch(&encode_append_request(&scope, 2, 2_000), &scope)
        .unwrap();

    let head_path = daemon.audit_head_path(&scope);
    let tip_path = daemon.audit_event_path(&scope, 2);
    let original_head_bytes = fs::read(&head_path).unwrap();
    let original_head = AuditHead::decode(&original_head_bytes).unwrap();
    let original_tip_bytes = fs::read(&tip_path).unwrap();

    let next_append = encode_append_request(&scope, 3, 3_000);
    let checkpoint_req = encode_checkpoint_request(&scope, 3_000);

    // 1. Tampered head digest -> ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT.
    let mut bad_digest_head = original_head;
    bad_digest_head.head[0] ^= 0xff;
    write_private_atomic(&head_path, &bad_digest_head.encode()).unwrap();
    assert_eq!(
        daemon.dispatch(&next_append, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );
    assert_eq!(
        daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );

    // 2. Tampered head last_time -> ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT.
    let mut bad_time_head = original_head;
    bad_time_head.last_time += 1;
    write_private_atomic(&head_path, &bad_time_head.encode()).unwrap();
    assert_eq!(
        daemon.dispatch(&next_append, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );
    assert_eq!(
        daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );

    // 3. Zero head count -> ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT.
    let zero_count_head = AuditHead {
        head: [0u8; 48],
        count: 0,
        last_time: 0,
    };
    write_private_atomic(&head_path, &zero_count_head.encode()).unwrap();
    assert_eq!(
        daemon.dispatch(&next_append, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );
    assert_eq!(
        daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );

    // 4. Head pointing to missing tip event -> ERR_M7_AUDIT_UNAVAILABLE.
    let mut missing_tip_head = original_head;
    missing_tip_head.count = 99;
    write_private_atomic(&head_path, &missing_tip_head.encode()).unwrap();
    assert_eq!(
        daemon.dispatch(&next_append, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_UNAVAILABLE")
    );
    assert_eq!(
        daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_UNAVAILABLE")
    );

    // Restore valid head, then tamper the tip event file.
    write_private_atomic(&head_path, &original_head_bytes).unwrap();

    // 5. Replace tip event with valid event for event #1 (mismatched digest/time/prior).
    let first_event_bytes = fs::read(daemon.audit_event_path(&scope, 1)).unwrap();
    fs::write(&tip_path, &first_event_bytes).unwrap();
    assert_eq!(
        daemon.dispatch(&next_append, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );
    assert_eq!(
        daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );

    // 6. Remove tip event file -> ERR_M7_AUDIT_UNAVAILABLE.
    fs::remove_file(&tip_path).unwrap();
    assert_eq!(
        daemon.dispatch(&next_append, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_UNAVAILABLE")
    );
    assert_eq!(
        daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_UNAVAILABLE")
    );

    // 7. Restore tip and verify retention capacity bound is enforced before writing.
    fs::write(&tip_path, &original_tip_bytes).unwrap();
    let max_count = pqvcs_server_hosted_ops::hosted_operations::MAX_AUDIT_EVENTS_PER_SCOPE;
    let max_tip_path = daemon.audit_event_path(&scope, max_count);
    fs::write(&max_tip_path, &original_tip_bytes).unwrap();
    let at_capacity_head = AuditHead {
        head: original_head.head,
        count: max_count,
        last_time: original_head.last_time,
    };
    write_private_atomic(&head_path, &at_capacity_head.encode()).unwrap();
    assert_eq!(
        daemon.dispatch(&next_append, &scope).unwrap_err(),
        rejected("ERR_M7_OPERATIONS_CAPACITY")
    );
    assert!(
        !daemon.audit_event_path(&scope, max_count + 1).exists(),
        "capacity failure must not write a new event file"
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn append_and_checkpoint_do_not_replay_earlier_event_files() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-telemetry-o1-regression-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
    let scope = [33u8; 48];
    let prior_count = 500u64;

    // Pre-populate only `head` and the single tip event file at index 500.
    // Earlier files (1..=499) are intentionally absent; full disk replay would fail.
    let prior_chain =
        AuditChain::from_verified_head(scope, [7u8; 48], 5_000, prior_count - 1).unwrap();
    let tip_event = prior_chain
        .prepare_event(AuditEventFact {
            scope_digest: scope,
            actor_alias: [2u8; 16],
            request_digest: [3u8; 48],
            action: AuditAction::Archive,
            subject_digest: [4u8; 48],
            revision: prior_count,
            outcome: AuditOutcome::Accepted,
            time_ms: 5_010,
        })
        .unwrap();
    write_immutable(
        &daemon.audit_event_path(&scope, prior_count),
        tip_event.payload(),
        false,
    )
    .unwrap();
    let head = AuditHead {
        head: *tip_event.digest(),
        count: prior_count,
        last_time: tip_event.fact().time_ms,
    };
    write_private_atomic(&daemon.audit_head_path(&scope), &head.encode()).unwrap();

    // Explicit full replay still requires historical files and fails as expected.
    assert_eq!(
        daemon.read_audit_chain(&scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_UNAVAILABLE")
    );

    // Both append_audit and checkpoint_audit succeed in O(1) without reading 1..=499.
    let append_resp = daemon
        .dispatch(
            &encode_append_request(&scope, prior_count + 1, 5_020),
            &scope,
        )
        .unwrap();
    let mut reader = Reader::new(&append_resp);
    reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
    assert_eq!(reader.u64().unwrap(), ACTION_APPEND_AUDIT);
    let appended_digest = reader.k().unwrap();
    let _appended_payload = reader.b().unwrap();
    assert_eq!(reader.u64().unwrap(), prior_count + 1);

    let cp_resp = daemon
        .dispatch(&encode_checkpoint_request(&scope, 5_030), &scope)
        .unwrap();
    let mut cp_reader = Reader::new(&cp_resp);
    cp_reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
    assert_eq!(cp_reader.u64().unwrap(), ACTION_CHECKPOINT_AUDIT);
    let _cp_digest = cp_reader.k().unwrap();
    let cp_payload = cp_reader.b().unwrap().bytes.to_vec();
    let checkpoint =
        pqvcs_server_hosted_ops::hosted_operations::AuditCheckpoint::decode(&cp_payload).unwrap();
    assert_eq!(checkpoint.event_count(), prior_count + 1);
    assert_eq!(checkpoint.head_digest(), &appended_digest);

    let _ = fs::remove_dir_all(dir);
}

fn decode_status_response(response: &[u8]) -> (u64, u64, u64, [u8; 48]) {
    let mut reader = Reader::new(response);
    reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
    assert_eq!(reader.u64().unwrap(), ACTION_READ_STATUS);
    let telemetry_bytes = reader.u64().unwrap();
    let scopes = reader.u64().unwrap();
    let audit_events = reader.u64().unwrap();
    let digest = reader.k().unwrap();
    assert_eq!(reader.pos(), response.len());
    (telemetry_bytes, scopes, audit_events, digest)
}

#[test]
fn status_is_scoped_to_caller_tenant_and_hides_global_spool_bytes() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-telemetry-status-isolation-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
    let scope_a =
        pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "scope-a").unwrap();
    let scope_b =
        pqvcs_hosted_net::HostedScope::new([2; 16], [2; 16], [2; 16], [2; 16], "scope-b").unwrap();
    let digest_a = canonical_scope_digest(&scope_a);
    let digest_b = canonical_scope_digest(&scope_b);
    assert_ne!(digest_a, digest_b);

    // Tenant B appends 2 audit events under Scope B and emits 1 telemetry observation.
    for (idx, req_id) in [
        (1u64, b"b-audit-1".as_slice()),
        (2u64, b"b-audit-2".as_slice()),
    ] {
        let resp = daemon
            .handle_request(
                "tenant-b",
                &HostedRequest {
                    scope: scope_b.clone(),
                    operation: "archive".into(),
                    request_id: req_id.to_vec(),
                    expected_revision: 0,
                    payload: encode_append_request(&digest_b, idx, 1_000 + idx * 10),
                },
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }
    let observation = OperationsObservation::Metric(MetricObservation {
        operation: ServiceOperation::Archive,
        phase: MetricPhase::Storage,
        result: OperationOutcome::HostAccepted,
        deployment: Deployment::Active,
        severity: AlertSeverity::None,
        value: MetricValue::DurationMs(15),
        time_ms: 1_030,
    });
    let encoded_obs = encode_observation(&observation).unwrap();
    let obs_payload = encode_request(ACTION_EMIT_OBSERVATION, |out| {
        encode_bytes_field(out, &encoded_obs);
    });
    let obs_resp = daemon
        .handle_request(
            "tenant-b",
            &HostedRequest {
                scope: scope_b.clone(),
                operation: "status".into(),
                request_id: b"b-obs-1".to_vec(),
                expected_revision: 0,
                payload: obs_payload,
            },
        )
        .unwrap();
    assert_eq!(obs_resp.outcome, "host-accepted");

    let status_payload = encode_request(ACTION_READ_STATUS, |_out| {});

    // Tenant A (empty Scope A) must observe zero counts and zero spool bytes,
    // without creating any audit directory for Scope A on read.
    let status_a = daemon
        .handle_request(
            "tenant-a",
            &HostedRequest {
                scope: scope_a.clone(),
                operation: "status".into(),
                request_id: b"a-status-1".to_vec(),
                expected_revision: 0,
                payload: status_payload.clone(),
            },
        )
        .unwrap();
    assert_eq!(status_a.outcome, "host-accepted");
    let (a_bytes, a_scopes, a_events, a_digest) = decode_status_response(&status_a.result);
    assert_eq!(a_bytes, 0);
    assert_eq!(a_scopes, 0);
    assert_eq!(a_events, 0);
    assert_eq!(a_digest, sha384(&0u64.to_be_bytes()));
    assert!(
        !daemon.audit_dir(&digest_a).exists(),
        "status read on empty scope must not create audit directory"
    );

    // Tenant B observes only its own scope's audit count and zero shared spool bytes.
    let status_b = daemon
        .handle_request(
            "tenant-b",
            &HostedRequest {
                scope: scope_b,
                operation: "status".into(),
                request_id: b"b-status-1".to_vec(),
                expected_revision: 0,
                payload: status_payload,
            },
        )
        .unwrap();
    assert_eq!(status_b.outcome, "host-accepted");
    let (b_bytes, b_scopes, b_events, b_digest) = decode_status_response(&status_b.result);
    assert_eq!(b_bytes, 0);
    assert_eq!(b_scopes, 1);
    assert_eq!(b_events, 2);
    assert_eq!(b_digest, sha384(&0u64.to_be_bytes()));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn status_fails_closed_on_corrupt_audit_head() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-telemetry-status-corrupt-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
    let scope = [44u8; 48];
    let status_payload = encode_request(ACTION_READ_STATUS, |_out| {});

    // Populate a valid head first, then corrupt it in three ways.
    daemon
        .dispatch(&encode_append_request(&scope, 1, 1_000), &scope)
        .unwrap();
    let head_path = daemon.audit_head_path(&scope);

    // 1. Corrupt bytes -> MalformedFrame.
    fs::write(&head_path, b"corrupt-head-bytes").unwrap();
    assert!(matches!(
        daemon.dispatch(&status_payload, &scope),
        Err(TransportError::MalformedFrame(_))
    ));

    // 2. Zero-count head -> ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT.
    let zero_head = AuditHead {
        head: [0u8; 48],
        count: 0,
        last_time: 0,
    };
    write_private_atomic(&head_path, &zero_head.encode()).unwrap();
    assert_eq!(
        daemon.dispatch(&status_payload, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
    );

    // 3. Oversized head (> 256 bytes) -> ERR_M7_AUDIT_UNAVAILABLE.
    fs::write(&head_path, vec![0xAA; 300]).unwrap();
    assert_eq!(
        daemon.dispatch(&status_payload, &scope).unwrap_err(),
        rejected("ERR_M7_AUDIT_UNAVAILABLE")
    );

    let _ = fs::remove_dir_all(dir);
}
