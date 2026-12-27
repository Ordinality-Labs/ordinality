use pqvcs_server_proofs_change::change_proof::{self, RecordKind};

use pqvcs_server_hosted_runtime::hosted_review::{
    FailureProjection, HostedReviewError, IngestOutcome, QueueFilter, QueueItemKind,
    RefusalReportSubmission, ReviewAuditResult, ReviewPolicyPin, ServiceProjection,
    SharedExceptionQueue,
};
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};

const POSITIVE_PROOF: &[u8] =
    include_bytes!("../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

fn scope() -> HostedScope {
    HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .expect("identity"),
        [3; 16],
        [4; 16],
        b"refs/heads/main".to_vec(),
    )
    .expect("scope")
}

fn proof_scope(proof: &[u8]) -> HostedScope {
    let envelope = change_proof::decode(proof).expect("proof decodes");
    let header = envelope.record(RecordKind::Header).expect("header");
    let repository = envelope.record(RecordKind::Repository).expect("repository");
    HostedScope::new(
        [0x01; 16],
        HostedRepositoryIdentity::new(
            repository
                .bytes(2)
                .expect("repository id")
                .try_into()
                .expect("repository id width"),
            header.uint(4).expect("format"),
            header.bytes(5).expect("hash algorithm").to_vec(),
            header.bytes(6).expect("signature profile").to_vec(),
        )
        .expect("identity"),
        repository
            .bytes(3)
            .expect("journal")
            .try_into()
            .expect("journal width"),
        repository
            .bytes(4)
            .expect("target")
            .try_into()
            .expect("target width"),
        b"refs/heads/main".to_vec(),
    )
    .expect("proof scope")
}

fn policy() -> ReviewPolicyPin {
    ReviewPolicyPin::new([5; 48], 1, 1, [6; 48]).expect("policy")
}

fn service() -> ServiceProjection {
    ServiceProjection::new(
        b"archived".to_vec(),
        b"witnessed".to_vec(),
        b"policy-current".to_vec(),
    )
    .expect("service")
}

fn report() -> RefusalReportSubmission {
    report_at(b"report bytes", b"run-1", 10)
}

fn report_at(bytes: &[u8], run_id: &[u8], time: u64) -> RefusalReportSubmission {
    RefusalReportSubmission::new(
        format!("attempt-{time}-{}", bytes.len()).into_bytes(),
        bytes.to_vec(),
        run_id.to_vec(),
        [7; 48].to_vec(),
        b"refs/heads/main".to_vec(),
        policy(),
        FailureProjection::new(
            b"ERR_ACW_SCOPE".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"demo/allowed.txt".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"narrow the delegation or remove the path".to_vec(),
            b"local verifier".to_vec(),
        )
        .expect("failure"),
        vec![b"demo/out-of-scope.txt".to_vec()],
        service(),
        time,
    )
    .expect("report")
}

#[test]
fn hosted_review_refusal_report_has_no_accepted_artifact() {
    let mut queue = SharedExceptionQueue::new();
    let outcome = queue
        .ingest_refusal_report(&scope(), &report())
        .expect("ingest");
    let IngestOutcome::NewSubject { subject_id, .. } = outcome else {
        panic!("new subject")
    };
    assert_eq!(
        queue.accepted_artifact(&scope(), subject_id),
        Err(HostedReviewError::NoAcceptedArtifact)
    );
    assert_eq!(
        queue
            .refusal_report_bytes(&scope(), subject_id)
            .expect("report"),
        b"report bytes"
    );
}

#[test]
fn hosted_review_revision_conflict_is_audited() {
    let mut queue = SharedExceptionQueue::new();
    let outcome = queue
        .ingest_refusal_report(&scope(), &report())
        .expect("ingest");
    let IngestOutcome::NewSubject { subject_id, .. } = outcome else {
        panic!("new subject")
    };
    let revision = queue
        .claim(&scope(), subject_id, b"reviewer-a1", 0, 11)
        .expect("claim");
    assert_eq!(revision, 1);
    let conflict = queue
        .mark_reviewed(&scope(), subject_id, b"reviewer-a1", 0, 12, b"done")
        .expect_err("stale revision");
    assert_eq!(conflict.code(), "host-conflict");
    let item = queue.get(&scope(), subject_id).expect("item");
    assert_eq!(item.summary.revision, 1);
    assert!(item
        .audit
        .iter()
        .any(|event| event.result == ReviewAuditResult::HostConflict));
}

#[test]
fn hosted_review_list_pagination_ordering_and_empty_scope() {
    let mut queue = SharedExceptionQueue::new();
    let scope_a = scope();
    let scope_b = proof_scope(POSITIVE_PROOF);

    assert!(queue.list(&scope_a, &QueueFilter::default()).is_empty());

    let mut expected = Vec::new();
    for (idx, time) in [(0u8, 30u64), (1, 10), (2, 20), (3, 20), (4, 10)] {
        let bytes = format!("report-{idx}");
        let run = format!("run-{}", idx % 2);
        let IngestOutcome::NewSubject { subject_id, .. } = queue
            .ingest_refusal_report(&scope_a, &report_at(bytes.as_bytes(), run.as_bytes(), time))
            .expect("ingest report")
        else {
            panic!("new subject");
        };
        expected.push((time, subject_id));
    }
    queue
        .ingest_refusal_report(&scope_b, &report_at(b"other-scope", b"run-0", 1))
        .expect("ingest other scope");

    expected.sort();
    let expected_ids: Vec<[u8; 16]> = expected.iter().map(|(_, id)| *id).collect();

    let all = queue.list(&scope_a, &QueueFilter::default());
    let all_ids: Vec<[u8; 16]> = all.iter().map(|row| row.subject_id).collect();
    assert_eq!(all_ids, expected_ids);

    let page = queue.list(
        &scope_a,
        &QueueFilter {
            offset: 1,
            limit: 2,
            ..QueueFilter::default()
        },
    );
    let page_ids: Vec<[u8; 16]> = page.iter().map(|row| row.subject_id).collect();
    assert_eq!(page_ids, expected_ids[1..3]);

    let zero_limit = queue.list(
        &scope_a,
        &QueueFilter {
            limit: 0,
            ..QueueFilter::default()
        },
    );
    assert!(zero_limit.is_empty());

    let empty_scope = HostedScope::new(
        [9; 16],
        scope_a.repository.clone(),
        [8; 16],
        [7; 16],
        b"refs/heads/empty".to_vec(),
    )
    .expect("empty scope");
    assert!(queue.list(&empty_scope, &QueueFilter::default()).is_empty());
}

#[test]
fn hosted_review_mark_superseded_prunes_empty_active_sets() {
    let scope = scope();
    let mut queue = SharedExceptionQueue::new();
    let IngestOutcome::NewSubject {
        subject_id: lone_id,
        ..
    } = queue
        .ingest_refusal_report(&scope, &report_at(b"lone-report", b"run-lone", 100))
        .expect("lone report")
    else {
        panic!("expected lone subject");
    };
    queue
        .active_proof_lanes
        .entry((scope.clone(), b"refs/heads/main".to_vec()))
        .or_default()
        .insert(lone_id);
    if let Some(subject) = queue.subjects.get_mut(&lone_id) {
        subject.item.summary.kind = QueueItemKind::AcceptedProof;
    }
    queue
        .mark_superseded(lone_id, [0xAA; 16], 120)
        .expect("mark superseded");
    assert!(queue.active_proof_lanes.is_empty());
    assert!(queue.active_scope_subjects.is_empty());
    assert!(queue.list(&scope, &QueueFilter::default()).is_empty());
    assert_eq!(
        queue
            .list(
                &scope,
                &QueueFilter {
                    include_superseded: true,
                    ..QueueFilter::default()
                },
            )
            .len(),
        1
    );
}
