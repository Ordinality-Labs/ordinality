use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pqvcs_server_hosted::hosted_archive::{archive_object_decode_count, HostedArchiveService};
use pqvcs_server_hosted::hosted_scope::HostOutcome;
use pqvcs_server_proofs::change_proof::{
    change_proof_bundle_read_count, decode, evaluate_decoded_verified_with_objects_at_times,
    DefaultProofSignatureVerifier, ProofSignatureVerifier, ProofVerdict, RefusalCode,
    SignatureVerificationRefusal, SignatureVerificationRequest,
};
use pqvcs_server_sim::SimArchiveStore;

use crate::m6_archive::{m6_fixture, request, FIXTURE_RETENTION_MS, SVC_T6_ARCHIVE_INTAKE_MS};

#[test]
fn m6_archive_multi_timestamp_verifies_signatures_once_and_cached_reads_skip_bundle_decode() {
    #[derive(Debug)]
    struct CountingVerifier {
        batch_calls: Arc<AtomicUsize>,
    }
    impl ProofSignatureVerifier for CountingVerifier {
        fn verify_signature(
            &self,
            algorithm: &[u8],
            public_key: &[u8],
            payload: &[u8],
            signature: &[u8],
        ) -> Result<(), SignatureVerificationRefusal> {
            DefaultProofSignatureVerifier
                .verify_signature(algorithm, public_key, payload, signature)
        }
        fn verify_signatures_batch(
            &self,
            requests: &[SignatureVerificationRequest<'_>],
        ) -> Vec<Result<(), SignatureVerificationRefusal>> {
            self.batch_calls.fetch_add(1, Ordering::SeqCst);
            DefaultProofSignatureVerifier.verify_signatures_batch(requests)
        }
    }

    let fixture = m6_fixture();
    let envelope = decode(&fixture.signed.proof_bytes).expect("decode signed fixture");
    let objects: BTreeMap<Vec<u8>, Vec<u8>> = fixture
        .signed
        .closure_objects
        .iter()
        .map(|obj| (obj.object_id.to_vec(), obj.bytes.clone()))
        .collect();
    let base_anchors = fixture
        .scopes
        .proof_trust_anchors(&fixture.alpha)
        .expect("trust anchors");
    let batch_calls = Arc::new(AtomicUsize::new(0));
    let counting_anchors = base_anchors
        .clone()
        .with_verifier(Arc::new(CountingVerifier {
            batch_calls: Arc::clone(&batch_calls),
        }));

    // Valid at both now_ms and future caller_time: signature batch runs exactly once.
    let future_valid = SVC_T6_ARCHIVE_INTAKE_MS + 5_000;
    let verdict = evaluate_decoded_verified_with_objects_at_times(
        &envelope,
        SVC_T6_ARCHIVE_INTAKE_MS,
        &[future_valid],
        &objects,
        &counting_anchors,
    );
    assert!(matches!(verdict, ProofVerdict::Accepted(_)));
    assert_eq!(
        batch_calls.load(Ordering::SeqCst),
        1,
        "multi-timestamp verification must run signature batch exactly once"
    );

    // Expired warrant at caller_time > now_ms: still runs signature batch once and refuses AcwExpired.
    let expired_time = FIXTURE_RETENTION_MS + 100_000_000;
    let refused = evaluate_decoded_verified_with_objects_at_times(
        &envelope,
        SVC_T6_ARCHIVE_INTAKE_MS,
        &[expired_time],
        &objects,
        &counting_anchors,
    );
    assert!(matches!(
        refused,
        ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwExpired
    ));
    assert_eq!(
        batch_calls.load(Ordering::SeqCst),
        2,
        "expired future timestamp check must not repeat signature verification"
    );

    // End-to-end retain (with future evaluation_time_ms), read_proof_set, and create_export:
    // read_proof_set and create_export must perform zero read_change_proof_bundle calls.
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let mut input = fixture.proof_input(Vec::new());
    input.evaluation_time_ms = Some(future_valid);
    let HostOutcome::Accepted(receipt) = archive
        .retain_proof_set(
            fixture.a1,
            &request("retain-future-eval"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap()
    else {
        panic!("expected retain_proof_set to succeed");
    };

    let before_reads = change_proof_bundle_read_count();
    let HostOutcome::Accepted(_) = archive.read_proof_set(
        fixture.a1,
        &fixture.alpha,
        receipt.proof_id,
        SVC_T6_ARCHIVE_INTAKE_MS,
        &fixture.scopes,
        &mut store,
    ) else {
        panic!("expected read_proof_set to succeed");
    };
    let before_export_decodes = archive_object_decode_count();
    let selected = BTreeSet::from([receipt.proof_id]);
    let HostOutcome::Accepted(_) = archive
        .create_export(
            fixture.a1,
            &request("export-cached"),
            &fixture.alpha,
            &selected,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap()
    else {
        panic!("expected create_export to succeed");
    };
    assert_eq!(
        archive_object_decode_count(),
        before_export_decodes,
        "create_export must not invoke per-object decode_object"
    );
    assert_eq!(
        change_proof_bundle_read_count(),
        before_reads,
        "cached read_proof_set and create_export must not call read_change_proof_bundle"
    );
}
