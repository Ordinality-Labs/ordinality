//! Regression tests for V2 protected proofs:
//! - Counting `ProofSignatureVerifier` with `evaluation_time_ms > now_ms` (single batch call).
//! - Refusal parity for stale witness intake reconciliation (`PccWitnessStale`) at `now_ms` vs
//!   `caller_time` and witness signature refusal precedence over stale `caller_time`.
//! - Bit-for-bit V2 archive package encoding parity with multiple closure & witness objects.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pqvcs_server_hosted_runtime::hosted_archive::{
    encode_archive_package, ArchiveObjectKind, ArchivedObject, ArchivedProofSet,
    HostedArchiveService, HostedArchiveStore, ProofSetInput,
};
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::{
    decode, evaluate_decoded_verified_with_object_lookup_and_times,
    evaluate_decoded_verified_with_objects, sha384, ProofEnvelope, ProofSignatureVerifier,
    ProofTrustAnchors, ProofVerdict, RefusalCode, SignatureVerificationRefusal,
    SignatureVerificationRequest,
};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedScope, RetentionTerms, TransferChoices,
    TransferKind,
};

use crate::support::v2_fixture::build_v2_proof_fixture;

#[derive(Debug)]
struct CountingVerifier {
    inner: Arc<dyn ProofSignatureVerifier>,
    batch_calls: AtomicUsize,
    sig_calls: AtomicUsize,
}

impl Default for CountingVerifier {
    fn default() -> Self {
        Self {
            inner: pqvcs_hosted_service::kernel_proof_verifier(),
            batch_calls: AtomicUsize::new(0),
            sig_calls: AtomicUsize::new(0),
        }
    }
}

impl ProofSignatureVerifier for CountingVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        self.sig_calls.fetch_add(1, Ordering::Relaxed);
        self.inner
            .verify_signature(algorithm, public_key, payload, signature)
    }

    fn verify_signatures_batch(
        &self,
        requests: &[SignatureVerificationRequest<'_>],
    ) -> Vec<Result<(), SignatureVerificationRefusal>> {
        self.batch_calls.fetch_add(1, Ordering::Relaxed);
        self.sig_calls.fetch_add(requests.len(), Ordering::Relaxed);
        self.inner.verify_signatures_batch(requests)
    }
}

fn enrolled_scope(
    scope: &HostedScope,
    anchors: ProofTrustAnchors,
) -> (HostedScopeService, HostedCaller) {
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [0x51; 48],
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
        ]),
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::AcwEvidence,
            EvidenceClass::WitnessEvidence,
            EvidenceClass::DependencyObjects,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
            EvidenceClass::ServiceAuditMetadata,
        ]),
        RetentionTerms {
            retention_ms: 1_209_600_000,
            cancellation_export_ms: 300_000,
        },
        [0x52; 48],
    )
    .expect("preview");
    let caller = HostedCaller::enrolled(scope.team_id, [0x53; 16]);
    let mut scopes = HostedScopeService::new();
    let req = HostedRequestId::new(b"enroll-v2-borrowed".to_vec()).expect("req");
    let outcome = scopes
        .enroll(
            &req,
            preview,
            vec![(
                caller.principal_id,
                BTreeSet::from([
                    HostedGrant::EnrolledReader,
                    HostedGrant::EvidenceWriter,
                    HostedGrant::EvidenceReader,
                    HostedGrant::Exporter,
                ]),
            )],
        )
        .expect("enroll");
    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    scopes
        .set_proof_trust_anchors(scope, anchors)
        .expect("set trust anchors");
    (scopes, caller)
}

fn sequential_two_timestamp_verdict(
    envelope: &ProofEnvelope,
    now_ms: u64,
    caller_time: Option<u64>,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    trust_anchors: &ProofTrustAnchors,
) -> ProofVerdict {
    let first = evaluate_decoded_verified_with_objects(envelope, now_ms, objects, trust_anchors);
    if !matches!(first, ProofVerdict::Accepted(_)) {
        return first;
    }
    if let Some(caller_ms) = caller_time
        && caller_ms != now_ms
    {
        return evaluate_decoded_verified_with_objects(envelope, caller_ms, objects, trust_anchors);
    }
    first
}

#[test]
fn v2_retain_with_future_evaluation_time_verifies_signatures_once_and_matches_legacy_encoding() {
    let fixture = build_v2_proof_fixture([0xC1; 16]);
    let counter = Arc::new(CountingVerifier::default());
    let anchors = fixture.trust_anchors.clone().with_verifier(counter.clone());
    let (scopes, caller) = enrolled_scope(&fixture.scope, anchors);

    let proof_name = "mm-protected-proof.ocp".to_owned();
    let proof_input = ProofSetInput {
        scope: fixture.scope.clone(),
        target: fixture.scope.target.clone(),
        proof_name: proof_name.clone(),
        proof_bytes: fixture.proof_bytes.clone(),
        objects: fixture.objects.clone(),
        evaluation_time_ms: Some(fixture.fresh_caller_ms),
        object_roots: vec!["objects".to_owned()],
    };

    let mut service = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let req = HostedRequestId::new(b"v2-retain-once".to_vec()).expect("req");
    let outcome = service
        .retain_proof_set(
            caller,
            &req,
            &proof_input,
            fixture.fresh_now_ms,
            &scopes,
            &mut store,
        )
        .expect("v2 retain_proof_set succeeds");
    let HostOutcome::Accepted(receipt) = outcome else {
        panic!("expected Accepted, got {outcome:?}");
    };

    assert_eq!(
        counter.batch_calls.load(Ordering::Relaxed),
        1,
        "V2 retain_proof_set with evaluation_time_ms > now_ms must execute verify_signatures_batch once"
    );
    assert!(
        counter.sig_calls.load(Ordering::Relaxed) >= 4,
        "expected both envelope and V2 witness signatures to be verified in the single batch"
    );

    // Compare published V2 archive package bytes bit-for-bit against encode_archive_package.
    let mut legacy_objects: Vec<ArchivedObject> = fixture
        .objects
        .iter()
        .map(|o| ArchivedObject {
            name: o.name.clone(),
            kind: o.kind,
            class: o.class,
            object_id: o.object_id,
            bytes: o.bytes.clone(),
        })
        .collect();
    legacy_objects.push(ArchivedObject {
        name: proof_name,
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: sha384(&fixture.proof_bytes),
        bytes: fixture.proof_bytes.clone(),
    });
    legacy_objects.sort_by(|a, b| a.name.cmp(&b.name));

    let legacy_proof_set = ArchivedProofSet {
        scope: fixture.scope.clone(),
        target: fixture.scope.target.clone(),
        proof_id: receipt.proof_id,
        proof_digest: receipt.proof_digest,
        inventory_revision: receipt.inventory_revision,
        intake_time_ms: fixture.fresh_now_ms,
        expires_at_ms: receipt.expires_at_ms,
        object_roots: vec!["objects".to_owned()],
        objects: legacy_objects,
        evaluation_time_ms: Some(fixture.fresh_caller_ms),
    };
    let expected_bytes = encode_archive_package(&legacy_proof_set).expect("legacy v2 encode");
    let actual_bytes = store
        .read_published_package(&fixture.scope, &receipt.proof_id)
        .expect("read published v2 package");

    assert_eq!(actual_bytes, expected_bytes);
    assert_eq!(receipt.package_digest, sha384(&expected_bytes));
}

#[test]
fn v2_stale_witness_reconciliation_refusal_parity_and_signature_precedence() {
    let fixture = build_v2_proof_fixture([0xC2; 16]);
    let envelope = decode(&fixture.proof_bytes).expect("decode v2");

    let owned_objects: BTreeMap<Vec<u8>, Vec<u8>> = fixture
        .objects
        .iter()
        .map(|o| (o.object_id.to_vec(), o.bytes.clone()))
        .collect();
    let borrowed_objects: BTreeMap<[u8; 48], &[u8]> = fixture
        .objects
        .iter()
        .map(|o| (o.object_id, o.bytes.as_slice()))
        .collect();

    // 1. Fresh at now_ms, stale at caller_time -> PccWitnessStale (matching sequential).
    let expected_stale_caller = sequential_two_timestamp_verdict(
        &envelope,
        fixture.fresh_now_ms,
        Some(fixture.stale_caller_ms),
        &owned_objects,
        &fixture.trust_anchors,
    );
    let actual_stale_caller = evaluate_decoded_verified_with_object_lookup_and_times(
        &envelope,
        fixture.fresh_now_ms,
        Some(fixture.stale_caller_ms),
        &borrowed_objects,
        &fixture.trust_anchors,
    );
    assert_eq!(actual_stale_caller, expected_stale_caller);
    assert!(
        matches!(
            actual_stale_caller,
            ProofVerdict::Refused(ref r) if r.code == RefusalCode::PccWitnessStale
        ),
        "expected PccWitnessStale, got {actual_stale_caller:?}"
    );

    // 2. Stale at now_ms -> PccWitnessStale (matching sequential).
    let expected_stale_now = sequential_two_timestamp_verdict(
        &envelope,
        fixture.stale_caller_ms,
        Some(fixture.stale_caller_ms + 10),
        &owned_objects,
        &fixture.trust_anchors,
    );
    let actual_stale_now = evaluate_decoded_verified_with_object_lookup_and_times(
        &envelope,
        fixture.stale_caller_ms,
        Some(fixture.stale_caller_ms + 10),
        &borrowed_objects,
        &fixture.trust_anchors,
    );
    assert_eq!(actual_stale_now, expected_stale_now);
    assert!(matches!(
        actual_stale_now,
        ProofVerdict::Refused(ref r) if r.code == RefusalCode::PccWitnessStale
    ));

    // 3. Corrupted witness signature + stale caller_time:
    //    witness signature refusal (PccWitnessMismatch) must take precedence over PccWitnessStale.
    let mut bad_owned = owned_objects;
    let pol_bytes = bad_owned
        .get_mut(fixture.policy_object_id.as_slice())
        .expect("policy object");
    let last = pol_bytes.last_mut().expect("non-empty policy pkg");
    *last ^= 0xFF;
    let bad_borrowed: BTreeMap<[u8; 48], &[u8]> = bad_owned
        .iter()
        .map(|(k, v)| (k.as_slice().try_into().expect("48 bytes"), v.as_slice()))
        .collect();

    let expected_bad_sig = sequential_two_timestamp_verdict(
        &envelope,
        fixture.fresh_now_ms,
        Some(fixture.stale_caller_ms),
        &bad_owned,
        &fixture.trust_anchors,
    );
    let actual_bad_sig = evaluate_decoded_verified_with_object_lookup_and_times(
        &envelope,
        fixture.fresh_now_ms,
        Some(fixture.stale_caller_ms),
        &bad_borrowed,
        &fixture.trust_anchors,
    );
    assert_eq!(actual_bad_sig, expected_bad_sig);
    assert!(
        matches!(
            actual_bad_sig,
            ProofVerdict::Refused(ref r) if r.code == RefusalCode::PccWitnessMismatch
        ),
        "expected PccWitnessMismatch to take precedence over stale caller_time, got {actual_bad_sig:?}"
    );
}
