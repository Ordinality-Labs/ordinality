use std::collections::{BTreeMap, BTreeSet};

use pqvcs_hosted_net::{HostedRequest, HostedScope as WireScope};
use pqvcs_hosted_store::HostedStateStore;
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, HostedGrant, HostedScope as CoreScope};

use crate::control_plane::{snap, Plane, EV_REVIEW, JOURNAL_HEAD_BYTES};
use crate::payload;

use std::sync::{Arc, Mutex};

use pqvcs_hosted_store::{
    JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot, MAX_RECORD_BYTES,
};
use pqvcs_wire::hosted_enrollment::{
    EvidenceClass, HostedRepositoryIdentity, RetentionTerms, TransferChoices, TransferKind,
};

type PendingKey = (Vec<u8>, Vec<u8>);
type PendingEntry = ([u8; 48], Option<Vec<u8>>);

#[derive(Default)]
struct TrackingStoreInner {
    head: Option<StateSnapshot>,
    journal: Vec<JournalEntry>,
    pending: BTreeMap<PendingKey, PendingEntry>,
    commit_calls: usize,
    append_bytes: Vec<(usize, usize)>,
}

#[derive(Clone, Default)]
struct TrackingStore {
    inner: Arc<Mutex<TrackingStoreInner>>,
}

impl HostedStateStore for TrackingStore {
    fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self.inner.lock().unwrap().head.clone())
    }

    fn commit(
        &mut self,
        _subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        if state.is_empty()
            || state.len() > MAX_RECORD_BYTES
            || audit.is_empty()
            || audit.len() > MAX_RECORD_BYTES
        {
            return Err(StorageFailure::BoundsExceeded);
        }
        let mut guard = self.inner.lock().unwrap();
        guard.commit_calls += 1;
        let actual_rev = guard.head.as_ref().map_or(0, |s| s.revision);
        let actual_fence = guard.head.as_ref().map_or(0, |s| s.fence.get());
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
        let revision = expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        guard.head = Some(StateSnapshot {
            bytes: state.to_vec(),
            revision,
            fence: next_fence,
        });
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn load_journal(&mut self, _subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let guard = self.inner.lock().unwrap();
        let Some(head) = guard.head.clone() else {
            return if guard.journal.is_empty() {
                Ok(None)
            } else {
                Err(StorageFailure::Corrupted)
            };
        };
        Ok(Some(JournalSnapshot {
            head,
            entries: guard.journal.clone(),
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
        let mut guard = self.inner.lock().unwrap();
        let actual_rev = guard.head.as_ref().map_or(0, |s| s.revision);
        let actual_fence = guard.head.as_ref().map_or(0, |s| s.fence.get());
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
        let revision = expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        guard.head = Some(StateSnapshot {
            bytes: head.to_vec(),
            revision,
            fence: next_fence,
        });
        guard.journal.push(JournalEntry {
            sequence: revision,
            payload: event.to_vec(),
        });
        guard.append_bytes.push((head.len(), event.len()));
        Ok(StateCommit {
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
        let mut guard = self.inner.lock().unwrap();
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some((existing, _)) = guard.pending.get(&key) {
            return if *existing == request_digest {
                Ok(())
            } else {
                Err(StorageFailure::AlreadyExists)
            };
        }
        guard.pending.insert(key, (request_digest, None));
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
        let mut guard = self.inner.lock().unwrap();
        let key = (operation.to_vec(), request_id.to_vec());
        let Some((existing, stored)) = guard.pending.get_mut(&key) else {
            return Err(StorageFailure::NotFound);
        };
        if *existing != request_digest {
            return Err(StorageFailure::AlreadyExists);
        }
        *stored = Some(result.to_vec());
        Ok(())
    }

    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        let guard = self.inner.lock().unwrap();
        Ok(
            match guard
                .pending
                .get(&(operation.to_vec(), request_id.to_vec()))
            {
                None => PendingResolution::Absent,
                Some((request_digest, None)) => PendingResolution::Pending {
                    request_digest: *request_digest,
                },
                Some((request_digest, Some(result))) => PendingResolution::Completed {
                    request_digest: *request_digest,
                    result: result.clone(),
                },
            },
        )
    }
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
    let store = TrackingStore::default();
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

    let guard = store.inner.lock().unwrap();
    assert_eq!(
        guard.commit_calls, 0,
        "control-plane mutations must use append_journal, not full-blob commit"
    );
    assert_eq!(guard.append_bytes.len(), count + 1);
    let first_report = guard.append_bytes[1];
    let last_report = *guard.append_bytes.last().unwrap();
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
    let cumulative_event_bytes: usize = guard.append_bytes.iter().map(|(_, ev)| *ev).sum();
    assert!(
        cumulative_event_bytes > MAX_RECORD_BYTES,
        "cumulative history ({cumulative_event_bytes} bytes) must exceed MAX_RECORD_BYTES ({MAX_RECORD_BYTES})"
    );
}

#[test]
fn restart_from_append_only_journal_and_legacy_v1_snapshot_reproduce_identical_state() {
    let (_, wire, preview) = sample_scope();
    let store = TrackingStore::default();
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
    let v1_store = TrackingStore::default();
    {
        let src = store.inner.lock().unwrap();
        let raw_events: Vec<Vec<u8>> = src.journal.iter().map(|e| e.payload.clone()).collect();
        let v1_blob = snap(&raw_events);
        let mut dst = v1_store.inner.lock().unwrap();
        dst.head = Some(StateSnapshot {
            bytes: v1_blob,
            revision: src.head.as_ref().unwrap().revision,
            fence: src.head.as_ref().unwrap().fence,
        });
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
