use std::collections::BTreeSet;

use pqvcs_hosted_net::{HostedRequest, HostedScope as WireScope};
use pqvcs_hosted_service::{payload, snap, Plane, EV_REVIEW, JOURNAL_HEAD_BYTES};
use pqvcs_hosted_store::{StateSnapshot, MAX_RECORD_BYTES};
use pqvcs_hosted_store_test_support::{InMemoryHostedStateStore, InMemoryStoreConfig};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity,
    HostedScope as CoreScope, RetentionTerms, TransferChoices, TransferKind,
};

fn tracking_store() -> InMemoryHostedStateStore {
    InMemoryHostedStateStore::with_config(
        InMemoryStoreConfig::default()
            .with_single_subject(true)
            .with_record_bounds_validation(true),
    )
}

fn sample_scope() -> (CoreScope, WireScope, EnrollmentPreview) {
    let scope = CoreScope::new(
        [1; 16],
        HostedRepositoryIdentity::new([2; 16], 1, b"sha-384".to_vec(), b"ed25519".to_vec())
            .unwrap(),
        [3; 16],
        [4; 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap();
    let wire = WireScope::new(
        scope.team_id,
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        "refs/heads/main",
    )
    .unwrap();
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [9; 48],
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::Reviewer,
        ]),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::ReviewSharing),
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
    .unwrap();
    (scope, wire, preview)
}

#[test]
fn append_only_journal_writes_constant_bytes_per_commit_and_exceeds_16mib_cumulative() {
    let (_, wire, preview) = sample_scope();
    let store = tracking_store();
    let mut plane = Plane::open(store.clone()).unwrap();

    let enroll_resp = plane
        .enroll_bootstrap(
            "alice",
            HostedRequest {
                scope: wire.clone(),
                operation: "enroll".to_owned(),
                request_id: b"enroll-0".to_vec(),
                expected_revision: 0,
                payload: payload::enroll(&preview.encode_vec().unwrap(), &["alice"]),
            },
        )
        .unwrap();
    assert_eq!(enroll_resp.outcome, "host-accepted");

    // Use a 16 KiB report payload per refusal report so 1,100 sequential
    // mutations exceed 16 MiB (16_777_216 bytes) of cumulative history.
    let large_detail = vec![b'x'; 16_000];
    let count = 1_100usize;
    for i in 0..count {
        let req = HostedRequest {
            scope: wire.clone(),
            operation: "review".to_owned(),
            request_id: format!("report-{i:05}").into_bytes(),
            expected_revision: 0,
            payload: payload::report(
                &wire,
                format!("attempt-{i:05}").as_bytes(),
                &large_detail,
                format!("run-{i:05}").as_bytes(),
                b"refs/heads/review-report",
                ([0x76; 48], 8, 1, [0x77; 48]),
                b"ERR_ACW_SCOPE",
                b"demo/out-of-scope.txt",
                b"narrow the delegation and rerun",
                100 + i as u64,
            ),
        };
        let resp = plane.handle("alice", req).unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }

    let append_bytes = store.append_sizes();
    assert_eq!(
        store.commit_calls(),
        0,
        "control-plane mutations must use append_journal, not full-blob commit"
    );
    assert_eq!(append_bytes.len(), count + 1);
    let first_report = append_bytes[1];
    let last_report = *append_bytes.last().unwrap();
    assert_eq!(
        first_report.0, JOURNAL_HEAD_BYTES,
        "head record must remain fixed-size"
    );
    assert_eq!(
        first_report.0, last_report.0,
        "head record size must not grow with event count"
    );
    assert_eq!(
        first_report.1, last_report.1,
        "event bytes written per commit must stay constant O(B) instead of growing linearly"
    );
    let cumulative_event_bytes: usize = append_bytes.iter().map(|(_, ev)| *ev).sum();
    assert!(
        cumulative_event_bytes > MAX_RECORD_BYTES,
        "cumulative history ({cumulative_event_bytes} bytes) must exceed MAX_RECORD_BYTES ({MAX_RECORD_BYTES})"
    );
}

#[test]
fn restart_from_append_only_journal_and_legacy_v1_snapshot_reproduce_identical_state() {
    let (_, wire, preview) = sample_scope();
    let store = tracking_store();
    let mut plane = Plane::open(store.clone()).unwrap();

    let enroll_req = HostedRequest {
        scope: wire.clone(),
        operation: "enroll".to_owned(),
        request_id: b"enroll-1".to_vec(),
        expected_revision: 0,
        payload: payload::enroll(&preview.encode_vec().unwrap(), &["alice", "bob"]),
    };
    assert_eq!(
        plane
            .enroll_bootstrap("alice", enroll_req.clone())
            .unwrap()
            .outcome,
        "host-accepted"
    );

    let report_req = HostedRequest {
        scope: wire.clone(),
        operation: "review".to_owned(),
        request_id: b"report-1".to_vec(),
        expected_revision: 0,
        payload: payload::report(
            &wire,
            b"attempt-1",
            b"ERR_ACW_SCOPE demo/out-of-scope.txt",
            b"run-1",
            b"refs/heads/review-report",
            ([0x76; 48], 8, 1, [0x77; 48]),
            b"ERR_ACW_SCOPE",
            b"demo/out-of-scope.txt",
            b"narrow the delegation and rerun",
            110,
        ),
    };
    let report_resp = plane.handle("alice", report_req.clone()).unwrap();
    assert_eq!(report_resp.outcome, "host-accepted");
    let (_, subject, _, _) = payload::ingest_result(&report_resp.result).unwrap();

    let claim_req = HostedRequest {
        scope: wire.clone(),
        operation: "review".to_owned(),
        request_id: b"claim-1".to_vec(),
        expected_revision: 0,
        payload: payload::claim(&wire, subject, 0, 120),
    };
    let claim_resp = plane.handle("alice", claim_req.clone()).unwrap();
    assert_eq!(claim_resp.outcome, "host-accepted");

    // Construct an equivalent legacy v1 monolithic snapshot from the exact
    // same journaled events with zero rows in the journal table.
    let v1_store = tracking_store();
    {
        let raw_events: Vec<Vec<u8>> = store
            .journal_entries(b"")
            .into_iter()
            .map(|e| e.payload)
            .collect();
        let v1_blob = snap(&raw_events);
        let head = store.state(b"").unwrap();
        v1_store.set_state(
            b"",
            Some(StateSnapshot {
                bytes: v1_blob,
                revision: head.revision,
                fence: head.fence,
            }),
        );
    }

    let plane_v2 = Plane::open(store.clone()).unwrap();
    let plane_v1 = Plane::open(v1_store.clone()).unwrap();

    assert_eq!(
        format!("{:?}", plane_v2.scopes),
        format!("{:?}", plane_v1.scopes)
    );
    assert_eq!(
        format!("{:?}", plane_v2.queue),
        format!("{:?}", plane_v1.queue)
    );
    assert_eq!(plane_v2.core_scopes, plane_v1.core_scopes);
    assert_eq!(plane_v2.event_count, plane_v1.event_count);

    // Verify cached() and journal_entry() return identical outcomes for
    // retries, conflicts, and missing entries on both v2 and legacy v1.
    let conflict_req = HostedRequest {
        scope: wire.clone(),
        operation: "review".to_owned(),
        request_id: b"claim-1".to_vec(),
        expected_revision: 0,
        payload: payload::claim(&wire, subject, 0, 999),
    };
    let missing_req = HostedRequest {
        scope: wire.clone(),
        operation: "review".to_owned(),
        request_id: b"missing-1".to_vec(),
        expected_revision: 0,
        payload: payload::claim(&wire, subject, 0, 120),
    };

    assert_eq!(
        plane_v2.cached(EV_REVIEW, &claim_req),
        Some(("host-inert-retry".to_owned(), claim_resp.result.clone()))
    );
    assert_eq!(
        plane_v1.cached(EV_REVIEW, &claim_req),
        plane_v2.cached(EV_REVIEW, &claim_req)
    );
    assert_eq!(
        plane_v2.cached(EV_REVIEW, &conflict_req),
        Some(("host-conflict".to_owned(), Vec::new()))
    );
    assert_eq!(
        plane_v1.cached(EV_REVIEW, &conflict_req),
        plane_v2.cached(EV_REVIEW, &conflict_req)
    );
    assert_eq!(plane_v2.cached(EV_REVIEW, &missing_req), None);
    assert_eq!(plane_v1.cached(EV_REVIEW, &missing_req), None);

    assert_eq!(
        plane_v2.journal_entry(EV_REVIEW, &claim_req),
        Some(("host-accepted".to_owned(), claim_resp.result.clone()))
    );
    assert_eq!(
        plane_v1.journal_entry(EV_REVIEW, &claim_req),
        plane_v2.journal_entry(EV_REVIEW, &claim_req)
    );
    assert_eq!(
        plane_v2.journal_entry(EV_REVIEW, &conflict_req),
        Some(("host-conflict".to_owned(), Vec::new()))
    );
    assert_eq!(
        plane_v1.journal_entry(EV_REVIEW, &conflict_req),
        plane_v2.journal_entry(EV_REVIEW, &conflict_req)
    );
    assert_eq!(plane_v2.journal_entry(EV_REVIEW, &missing_req), None);
    assert_eq!(plane_v1.journal_entry(EV_REVIEW, &missing_req), None);
}
