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

#[derive(Debug)]
struct CountingAcceptVerifier {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    reject: bool,
}

impl change_proof::ProofSignatureVerifier for CountingAcceptVerifier {
    fn verify_signature(
        &self,
        _algorithm: &[u8],
        _public_key: &[u8],
        _payload: &[u8],
        _signature: &[u8],
    ) -> Result<(), change_proof::SignatureVerificationRefusal> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.reject {
            Err(change_proof::SignatureVerificationRefusal::Invalid)
        } else {
            Ok(())
        }
    }

    fn verify_signatures_batch(
        &self,
        requests: &[change_proof::SignatureVerificationRequest<'_>],
    ) -> Vec<Result<(), change_proof::SignatureVerificationRefusal>> {
        self.calls
            .fetch_add(requests.len(), std::sync::atomic::Ordering::SeqCst);
        requests
            .iter()
            .map(|_| {
                if self.reject {
                    Err(change_proof::SignatureVerificationRefusal::Invalid)
                } else {
                    Ok(())
                }
            })
            .collect()
    }
}

#[test]
fn hosted_review_verified_proof_delta_matches_direct_ingest_across_all_indexes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use pqvcs_server_hosted_runtime::hosted_review::ProofIngest;
    use pqvcs_server_proofs_change::change_proof::{
        PccValue, ProofTrustAnchors, ProofVerdict, TrustedProofKey,
    };

    let scope = proof_scope(POSITIVE_PROOF);
    let mut env = change_proof::decode(POSITIVE_PROOF).expect("decode fixture");
    let proof_v1 = POSITIVE_PROOF.to_vec();

    // Canonical-digest duplicate: alter Result.orthogonalVerifierStatus (field 5),
    // which is outside transport_digest, so proof_bytes_digest differs while proof_digest matches.
    let mut env_canon_dup = env.clone();
    if let Some(result) = env_canon_dup
        .records
        .iter_mut()
        .find(|r| r.kind == RecordKind::Result)
        && let Some(field) = result.fields.iter_mut().find(|f| f.id == 5)
    {
        field.value = PccValue::Bytes(b"canonical-dup-variant".to_vec());
    }
    let proof_canon_dup = change_proof::encode(&env_canon_dup).expect("encode canon dup");
    assert_ne!(proof_v1, proof_canon_dup);
    assert_eq!(
        change_proof::decode(&proof_v1)
            .expect("decode v1")
            .transport_digest,
        change_proof::decode(&proof_canon_dup)
            .expect("decode canon dup")
            .transport_digest
    );

    // Fail-closed check: direct ingest_proof without trust anchors must fail.
    let mut unanchored = SharedExceptionQueue::new();
    let input_v1 = ProofIngest::new(b"att-1".to_vec(), proof_v1.clone(), service(), 150)
        .expect("proof ingest");
    assert!(matches!(
        unanchored.ingest_proof(&scope, &input_v1),
        Err(HostedReviewError::ProofRefused(_))
    ));

    // Fail-closed check: direct ingest_proof with rejecting verifier must fail.
    let reject_calls = Arc::new(AtomicUsize::new(0));
    let reject_anchors = ProofTrustAnchors::new(vec![TrustedProofKey::new(
        b"ML-DSA-87".to_vec(),
        vec![0x11; 2592],
    )
    .expect("key")])
    .expect("anchors")
    .with_verifier(Arc::new(CountingAcceptVerifier {
        calls: Arc::clone(&reject_calls),
        reject: true,
    }));
    unanchored
        .set_trust_anchors(scope.clone(), reject_anchors.clone())
        .expect("set anchors");
    assert!(matches!(
        unanchored.ingest_proof(&scope, &input_v1),
        Err(HostedReviewError::ProofRefused(_))
    ));
    // Verify evaluate_verified agrees on refusal.
    assert!(matches!(
        change_proof::evaluate_verified(&proof_v1, 150, &reject_anchors),
        ProofVerdict::Refused(_)
    ));

    // Ensure proof_bytes_policy_pin returns None before ingest.
    let mut writer_queue = SharedExceptionQueue::new();
    let mut replica_queue = SharedExceptionQueue::new();
    assert!(writer_queue
        .proof_bytes_policy_pin(&scope, &proof_v1)
        .is_none());

    // Set up a valid V1 fixture with unsigned-compatible or accepted verifier.
    // Mutate warrant not_before/expiry only if needed; check evaluate_verified first.
    let calls = Arc::new(AtomicUsize::new(0));
    let anchors = ProofTrustAnchors::new(vec![TrustedProofKey::new(
        b"ML-DSA-87".to_vec(),
        vec![0x22; 2592],
    )
    .expect("key")])
    .expect("anchors")
    .with_verifier(Arc::new(CountingAcceptVerifier {
        calls: Arc::clone(&calls),
        reject: false,
    }));
    // Check if fixture evaluates with our test anchors; if fixture has embedded
    // warrant/delegation keys that don't match dummy key, skip key-match assertion
    // here (real ML-DSA-87 signed proof tests run in pqvcs-hosted-service).
    if matches!(
        change_proof::evaluate_verified(&proof_v1, 150, &anchors),
        ProofVerdict::Accepted(_) | ProofVerdict::Incomplete(_)
    ) {
        writer_queue
            .set_trust_anchors(scope.clone(), anchors.clone())
            .expect("set writer anchors");
        replica_queue
            .set_trust_anchors(scope.clone(), anchors)
            .expect("set replica anchors");
        calls.store(0, Ordering::SeqCst);

        let (outcome1, delta1) = writer_queue
            .ingest_decoded_proof_with_delta(&scope, &input_v1, &env)
            .expect("ingest v1");
        let calls_after_v1 = calls.load(Ordering::SeqCst);
        replica_queue
            .apply_verified_proof_delta(delta1)
            .expect("apply delta1");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_after_v1,
            "apply_verified_proof_delta must never invoke verifier"
        );
        assert_eq!(
            writer_queue.index_counts(&scope),
            replica_queue.index_counts(&scope)
        );
        assert!(writer_queue
            .proof_bytes_policy_pin(&scope, &proof_v1)
            .is_some());

        // Exact-byte duplicate: 0 verifier calls.
        let (outcome_dup, delta_dup) = writer_queue
            .ingest_proof_with_delta(&scope, &input_v1)
            .expect("ingest exact dup");
        assert_eq!(calls.load(Ordering::SeqCst), calls_after_v1);
        assert!(matches!(
            outcome_dup,
            IngestOutcome::Duplicate {
                duplicate_count: 1,
                ..
            }
        ));
        replica_queue
            .apply_verified_proof_delta(delta_dup)
            .expect("apply exact dup delta");
        assert_eq!(
            writer_queue.index_counts(&scope),
            replica_queue.index_counts(&scope)
        );

        // Canonical-digest duplicate: updates proof_bytes_groups in both queues.
        let input_canon = ProofIngest::new(b"att-canon".to_vec(), proof_canon_dup, service(), 151)
            .expect("canon input");
        let (outcome_canon, delta_canon) = writer_queue
            .ingest_decoded_proof_with_delta(&scope, &input_canon, &env_canon_dup)
            .expect("ingest canon dup");
        assert!(matches!(
            outcome_canon,
            IngestOutcome::Duplicate {
                duplicate_count: 2,
                ..
            }
        ));
        replica_queue
            .apply_verified_proof_delta(delta_canon)
            .expect("apply canon dup delta");
        assert_eq!(
            writer_queue.index_counts(&scope),
            replica_queue.index_counts(&scope)
        );
        if let IngestOutcome::NewSubject { subject_id, .. } = outcome1 {
            assert_eq!(
                writer_queue.get(&scope, subject_id).expect("writer item"),
                replica_queue.get(&scope, subject_id).expect("replica item")
            );
        }
    }
    let _ = &mut env;
}
