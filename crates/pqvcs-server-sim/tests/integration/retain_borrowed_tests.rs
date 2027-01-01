//! Regression tests for borrowed multi-timestamp proof verification and direct
//! borrowed archive package encoding.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use pqvcs_server_hosted::hosted_archive::{
    encode_archive_package, ArchiveObjectInput, ArchiveObjectKind, ArchivedObject,
    ArchivedProofSet, HostedArchiveService, HostedArchiveStore, ProofSetInput,
};
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs::change_proof::{
    decode, encode, evaluate_decoded_verified_with_object_lookup_and_times,
    evaluate_decoded_verified_with_objects, DefaultProofSignatureVerifier, PccValue,
    ProofSignatureVerifier, ProofTrustAnchors, ProofVerdict, RecordKind, RefusalCode,
    SignatureVerificationRefusal, SignatureVerificationRequest,
};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_server_sim_test_support::m6_signed_proof::{
    scope_from_proof, signed_agent_proof_for_scope, SignedM6Proof, POSITIVE_PROOF,
};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedScope, RetentionTerms, TransferChoices,
    TransferKind,
};
use pqvcs_wire::sha384;

#[derive(Debug, Default)]
struct CountingVerifier {
    batch_calls: AtomicUsize,
    sig_calls: AtomicUsize,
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
        DefaultProofSignatureVerifier.verify_signature(algorithm, public_key, payload, signature)
    }

    fn verify_signatures_batch(
        &self,
        requests: &[SignatureVerificationRequest<'_>],
    ) -> Vec<Result<(), SignatureVerificationRefusal>> {
        self.batch_calls.fetch_add(1, Ordering::Relaxed);
        self.sig_calls.fetch_add(requests.len(), Ordering::Relaxed);
        DefaultProofSignatureVerifier.verify_signatures_batch(requests)
    }
}

fn enrolled_scope(
    scope: &HostedScope,
    anchors: ProofTrustAnchors,
) -> (HostedScopeService, HostedCaller) {
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [7; 48],
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
        ]),
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::DependencyObjects,
        ]),
        RetentionTerms {
            retention_ms: 100_000,
            cancellation_export_ms: 10_000,
        },
        [8; 48],
    )
    .expect("preview");
    let caller = HostedCaller::enrolled(scope.team_id, [11; 16]);
    let mut scopes = HostedScopeService::new();
    let enroll_req = HostedRequestId::new(b"enroll-borrowed-test".to_vec()).expect("req");
    let outcome = scopes
        .enroll(
            &enroll_req,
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
    envelope: &pqvcs_server_proofs::change_proof::ProofEnvelope,
    now_ms: u64,
    caller_time: Option<u64>,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    trust_anchors: &ProofTrustAnchors,
) -> ProofVerdict {
    let first = evaluate_decoded_verified_with_objects(envelope, now_ms, objects, trust_anchors);
    if !matches!(first, ProofVerdict::Accepted(_)) {
        return first;
    }
    if let Some(t) = caller_time
        && t != now_ms
    {
        let second = evaluate_decoded_verified_with_objects(envelope, t, objects, trust_anchors);
        if !matches!(second, ProofVerdict::Accepted(_)) {
            return second;
        }
    }
    first
}

fn make_input_with_extra_objects(
    scope: &HostedScope,
    fixture: &SignedM6Proof,
    evaluation_time_ms: Option<u64>,
) -> ProofSetInput {
    // Include objects that sort both BEFORE and AFTER `objects/proof.ocp` to
    // verify exact lexicographic ordering in direct archive package encoding.
    let before_bytes = b"lexicographically-before-proof".to_vec();
    let after_bytes = b"lexicographically-after-proof".to_vec();
    let mut objects = fixture.closure_objects.clone();
    objects.push(ArchiveObjectInput {
        name: "objects/aaa-before.bin".to_owned(),
        kind: ArchiveObjectKind::GitMapping,
        class: EvidenceClass::DependencyObjects,
        object_id: sha384(&before_bytes),
        bytes: before_bytes,
        in_declared_closure: false,
    });
    objects.push(ArchiveObjectInput {
        name: "objects/zzz-after.bin".to_owned(),
        kind: ArchiveObjectKind::GitMapping,
        class: EvidenceClass::DependencyObjects,
        object_id: sha384(&after_bytes),
        bytes: after_bytes,
        in_declared_closure: false,
    });
    objects.sort_by(|left, right| left.name.cmp(&right.name));
    ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: "objects/proof.ocp".to_owned(),
        proof_bytes: fixture.proof_bytes.clone(),
        objects,
        evaluation_time_ms,
        object_roots: vec!["objects".to_owned(), "extra-root".to_owned()],
    }
}

#[test]
fn retain_v1_with_future_evaluation_time_runs_verify_signatures_batch_once() {
    let scope = scope_from_proof([0x01; 16], POSITIVE_PROOF);
    let fixture = signed_agent_proof_for_scope(&scope, 100, 200);
    let counter = Arc::new(CountingVerifier::default());
    let anchors = fixture.trust_anchors.clone().with_verifier(counter.clone());
    let (scopes, caller) = enrolled_scope(&scope, anchors);

    let input = make_input_with_extra_objects(&scope, &fixture, Some(150));
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::default();
    let req = HostedRequestId::new(b"v1-single-batch".to_vec()).expect("req");

    let outcome = archive
        .retain_proof_set(caller, &req, &input, 120, &scopes, &mut store)
        .expect("retain succeeds");
    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    assert_eq!(
        counter.batch_calls.load(Ordering::Relaxed),
        1,
        "verify_signatures_batch must execute once when evaluation_time_ms > now_ms"
    );
    assert_eq!(
        counter.sig_calls.load(Ordering::Relaxed),
        3,
        "warrant + delegation + action signatures must each be verified once"
    );
}

#[test]
fn direct_archive_package_encoding_matches_legacy_encode_archive_package_bit_for_bit() {
    let scope = scope_from_proof([0x01; 16], POSITIVE_PROOF);
    let fixture = signed_agent_proof_for_scope(&scope, 100, 200);
    let (scopes, caller) = enrolled_scope(&scope, fixture.trust_anchors.clone());

    let now_ms = 120_u64;
    let eval_time_ms = Some(150_u64);
    let input = make_input_with_extra_objects(&scope, &fixture, eval_time_ms);

    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::default();
    let req = HostedRequestId::new(b"v1-byte-parity".to_vec()).expect("req");
    let HostOutcome::Accepted(receipt) = archive
        .retain_proof_set(caller, &req, &input, now_ms, &scopes, &mut store)
        .expect("retain succeeds")
    else {
        panic!("expected HostOutcome::Accepted");
    };

    let published_bytes = store
        .read_published_package(&scope, &receipt.proof_id)
        .expect("read published package");

    // Reconstruct the exact legacy `ArchivedProofSet` and encode with `encode_archive_package`.
    let mut legacy_objects = Vec::with_capacity(input.objects.len() + 1);
    legacy_objects.push(ArchivedObject {
        name: input.proof_name.clone(),
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: receipt.proof_id,
        bytes: input.proof_bytes.clone(),
    });
    for object in &input.objects {
        legacy_objects.push(ArchivedObject {
            name: object.name.clone(),
            kind: object.kind,
            class: object.class,
            object_id: object.object_id,
            bytes: object.bytes.clone(),
        });
    }
    legacy_objects.sort_by(|left, right| left.name.cmp(&right.name));

    let legacy_proof_set = ArchivedProofSet {
        scope: input.scope.clone(),
        target: input.target.clone(),
        proof_id: receipt.proof_id,
        proof_digest: receipt.proof_digest,
        inventory_revision: receipt.inventory_revision,
        intake_time_ms: now_ms,
        expires_at_ms: receipt.expires_at_ms,
        evaluation_time_ms: eval_time_ms,
        object_roots: input.object_roots.clone(),
        objects: legacy_objects,
    };
    let legacy_bytes = encode_archive_package(&legacy_proof_set).expect("legacy encode");

    assert_eq!(
        published_bytes, legacy_bytes,
        "direct borrowed archive encoding must be bit-for-bit identical to encode_archive_package"
    );
    assert_eq!(receipt.package_digest, sha384(&legacy_bytes));
}

#[test]
fn multi_timestamp_refusal_parity_matches_two_sequential_evaluations() {
    let scope = scope_from_proof([0x01; 16], POSITIVE_PROOF);
    let fixture = signed_agent_proof_for_scope(&scope, 100, 200);
    let envelope = decode(&fixture.proof_bytes).expect("decode fixture");
    let owned_objects: BTreeMap<Vec<u8>, Vec<u8>> = fixture
        .closure_objects
        .iter()
        .map(|o| (o.object_id.to_vec(), o.bytes.clone()))
        .collect();
    let borrowed_objects: BTreeMap<[u8; 48], &[u8]> = fixture
        .closure_objects
        .iter()
        .map(|o| (o.object_id, o.bytes.as_slice()))
        .collect();

    // Test matrix: valid both, expired at caller_time, not-yet-valid at now_ms,
    // expired at now_ms, not-yet-valid at caller_time, now_ms refusal precedence
    // over caller_time refusal.
    let cases = [
        (120_u64, Some(150_u64)), // both valid
        (120_u64, Some(250_u64)), // valid at now_ms, expired warrant at caller_time
        (50_u64, Some(150_u64)),  // not-yet-valid at now_ms, valid at caller_time
        (50_u64, Some(250_u64)), // not-yet-valid at now_ms AND expired at caller_time (now_ms wins)
        (250_u64, Some(50_u64)), // expired at now_ms AND not-yet-valid at caller_time (now_ms wins)
        (150_u64, Some(50_u64)), // valid at now_ms, not-yet-valid at caller_time
    ];
    for (now_ms, caller_time) in cases {
        let expected = sequential_two_timestamp_verdict(
            &envelope,
            now_ms,
            caller_time,
            &owned_objects,
            &fixture.trust_anchors,
        );
        let actual = evaluate_decoded_verified_with_object_lookup_and_times(
            &envelope,
            now_ms,
            caller_time,
            &borrowed_objects,
            &fixture.trust_anchors,
        );
        assert_eq!(
            actual, expected,
            "verdict mismatch for now_ms={now_ms}, caller_time={caller_time:?}"
        );
    }

    // Corrupted envelope signature when caller_time is expired: envelope signature
    // refusal must take precedence over caller_time refusal.
    let mut bad_sig_env = envelope.clone();
    if let Some(warrant) = bad_sig_env
        .records
        .iter_mut()
        .find(|r| r.kind == RecordKind::Warrant)
        && let Some(sig_field) = warrant.fields.iter_mut().find(|f| f.id == 24)
        && let PccValue::Bytes(bytes) = &mut sig_field.value
        && let Some(first) = bytes.first_mut()
    {
        *first ^= 0xFF;
    }
    let bad_sig_bytes = encode(&bad_sig_env).expect("re-encode bad sig");
    let bad_sig_decoded = decode(&bad_sig_bytes).expect("decode bad sig");
    let expected_sig = sequential_two_timestamp_verdict(
        &bad_sig_decoded,
        120,
        Some(250),
        &owned_objects,
        &fixture.trust_anchors,
    );
    let actual_sig = evaluate_decoded_verified_with_object_lookup_and_times(
        &bad_sig_decoded,
        120,
        Some(250),
        &borrowed_objects,
        &fixture.trust_anchors,
    );
    assert_eq!(actual_sig, expected_sig);
    assert!(matches!(
        actual_sig,
        ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwSignatureInvalid
    ));
}

#[test]
fn multi_timestamp_refusal_parity_expired_delegation_at_caller_time() {
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::record::action::{ActionRecord, ActionScope, ActionType};
    use pqvcs_kernel::record::agent_change_warrant::{
        compute_use_key, sign_warrant, AgentChangeWarrant,
    };
    use pqvcs_kernel::record::delegation::{DelegationRecord, DelegationScope};
    use pqvcs_kernel::record::{SignedRecord, StoredRecord};
    use pqvcs_server_proofs::change_proof::{
        authorization_digest, durability_digest, proposal_digest, warrant_digest, TrustedProofKey,
    };

    let scope = scope_from_proof([0x77; 16], POSITIVE_PROOF);
    let base = signed_agent_proof_for_scope(&scope, 100, 300);
    let mut env = decode(&base.proof_bytes).expect("decode base proof");

    let device_kp = KeyPair::generate(Profile::Strict).expect("device key");
    let agent_kp = KeyPair::generate(Profile::Strict).expect("agent key");

    let repository = scope.repository.repository_id.to_vec();
    let (previous_revision, previous_tree) = {
        let repo_rec = env.record(RecordKind::Repository).unwrap();
        (
            repo_rec.bytes(5).unwrap().to_vec(),
            repo_rec.bytes(7).unwrap().to_vec(),
        )
    };
    let (run_id, paths, input_ids, output_ids) = {
        let prop = env.record(RecordKind::Proposal).unwrap();
        (
            prop.bytes(7).unwrap().to_vec(),
            prop.bytes_list(3).unwrap().to_vec(),
            prop.bytes_list(4).unwrap().to_vec(),
            prop.bytes_list(5).unwrap().to_vec(),
        )
    };
    let (policy_digest, policy_epoch) = {
        let pol = env.record(RecordKind::Policy).unwrap();
        (pol.bytes(7).unwrap().to_vec(), pol.uint(2).unwrap())
    };
    let (warrant_id, nonce, branch_or_target) = {
        let war = env.record(RecordKind::Warrant).unwrap();
        (
            war.bytes(3).unwrap().to_vec(),
            war.bytes(4).unwrap().to_vec(),
            war.bytes(6).unwrap().to_vec(),
        )
    };

    // Delegation expires at 150 while warrant remains valid until 300.
    let delegation_record = DelegationRecord {
        delegator: device_kp.key_id(),
        agent_public_key: agent_kp.public().clone(),
        workload: b"delegation-expiry-parity-test".to_vec(),
        agent_run: run_id.clone(),
        scopes: vec![DelegationScope {
            repository: repository.clone(),
            patterns: paths.clone(),
            actions: vec![ActionType::Land],
        }],
        not_before: 100,
        expiry: 150,
    };
    let signed_delegation = SignedRecord::sign(&delegation_record, &device_kp, Profile::Strict)
        .expect("sign delegation");
    let delegation_id = signed_delegation.entry_id(HashAlgorithm::Sha384);
    let delegation_bytes = StoredRecord::from_signed(&signed_delegation)
        .encode()
        .expect("encode delegation");

    let set_field =
        |rec: &mut pqvcs_server_proofs::change_proof::ProofRecord, id: u64, val: PccValue| {
            for field in &mut rec.fields {
                if field.id == id {
                    field.value = val;
                    return;
                }
            }
            panic!("missing field {id} in {:?}", rec.kind);
        };

    let proposal_digest_bytes = {
        let prop = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Proposal)
            .unwrap();
        set_field(prop, 8, PccValue::Bytes(delegation_id.clone()));
        let d = proposal_digest(prop).unwrap().to_vec();
        set_field(prop, 9, PccValue::Bytes(d.clone()));
        d
    };

    let proposal_oid =
        ObjectId::from_digest(HashAlgorithm::Sha384, &proposal_digest_bytes).unwrap();
    let use_key = compute_use_key(
        HashAlgorithm::Sha384,
        &repository,
        &warrant_id,
        &proposal_oid,
    )
    .unwrap();
    let warrant_record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce,
        repository: repository.clone(),
        branch_or_target,
        run: run_id.clone(),
        delegation: delegation_id.clone(),
        agent_key: agent_kp.key_id(),
        delegator_key: device_kp.key_id(),
        action: ActionType::Land,
        paths: paths.clone(),
        previous_revision: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_revision)
            .unwrap(),
        previous_tree: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_tree).unwrap(),
        proposal: proposal_oid,
        policy_digest: ObjectId::from_digest(HashAlgorithm::Sha384, &policy_digest).unwrap(),
        policy_epoch,
        not_before: 100,
        expiry: 300,
        maximum_one_use_window: 1_200,
        use_key: use_key.clone(),
    };
    let signed_warrant =
        sign_warrant(&warrant_record, &device_kp, Profile::Strict).expect("sign warrant");
    {
        let war = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Warrant)
            .unwrap();
        set_field(war, 8, PccValue::Bytes(delegation_id.clone()));
        set_field(
            war,
            9,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(
            war,
            10,
            PccValue::Bytes(device_kp.key_id().as_bytes().to_vec()),
        );
        set_field(war, 16, PccValue::Bytes(proposal_digest_bytes));
        set_field(war, 19, PccValue::Uint(100));
        set_field(war, 20, PccValue::Uint(300));
        set_field(war, 21, PccValue::Uint(1_200));
        set_field(war, 22, PccValue::Bytes(use_key.digest().to_vec()));
        set_field(war, 23, PccValue::Bytes(signed_warrant.payload.clone()));
        set_field(
            war,
            24,
            PccValue::Bytes(signed_warrant.signature.bytes().to_vec()),
        );
        let d = warrant_digest(war).unwrap().to_vec();
        set_field(war, 25, PccValue::Bytes(d));
    }

    let action_record = ActionRecord {
        action_type: ActionType::Land,
        actor: agent_kp.key_id(),
        device: b"delegation-expiry-parity-test".to_vec(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run_id.clone()),
        scope: ActionScope { repository, paths },
        base: None,
        inputs: input_ids
            .iter()
            .map(|id| ObjectId::from_digest(HashAlgorithm::Sha384, id).unwrap())
            .collect(),
        outputs: output_ids
            .iter()
            .map(|id| ObjectId::from_digest(HashAlgorithm::Sha384, id).unwrap())
            .collect(),
        intent: None,
        client_time: 100,
    };
    let signed_action =
        SignedRecord::sign(&action_record, &agent_kp, Profile::Strict).expect("sign action");
    {
        let auth = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Authorization)
            .unwrap();
        set_field(auth, 1, PccValue::Bytes(signed_action.payload.clone()));
        set_field(
            auth,
            4,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(auth, 5, PccValue::Bytes(run_id));
        set_field(auth, 6, PccValue::Bytes(delegation_id));
        set_field(
            auth,
            10,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(
            auth,
            12,
            PccValue::Bytes(signed_action.signature.bytes().to_vec()),
        );
        set_field(auth, 13, PccValue::Bytes(delegation_bytes));
        let d = authorization_digest(auth).unwrap().to_vec();
        set_field(auth, 16, PccValue::Bytes(d));
    }
    {
        let dur = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Durability)
            .unwrap();
        set_field(dur, 14, PccValue::Bytes(use_key.digest().to_vec()));
        let d = durability_digest(dur).unwrap().to_vec();
        set_field(dur, 16, PccValue::Bytes(d));
    }
    let provisional = encode(&env).expect("encode provisional");
    let env_digest = decode(&provisional).unwrap().transport_digest;
    let updates = [
        (6, env_digest.to_vec()),
        (
            7,
            env.record(RecordKind::Proposal)
                .unwrap()
                .bytes(9)
                .unwrap()
                .to_vec(),
        ),
        (
            9,
            env.record(RecordKind::Warrant)
                .unwrap()
                .bytes(25)
                .unwrap()
                .to_vec(),
        ),
        (
            10,
            env.record(RecordKind::Authorization)
                .unwrap()
                .bytes(16)
                .unwrap()
                .to_vec(),
        ),
        (
            12,
            env.record(RecordKind::Durability)
                .unwrap()
                .bytes(16)
                .unwrap()
                .to_vec(),
        ),
    ];
    {
        let res = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Result)
            .unwrap();
        for (id, val) in updates {
            set_field(res, id, PccValue::Bytes(val));
        }
    }
    let encoded = encode(&env).expect("encode proof");
    let decoded = decode(&encoded).expect("decode proof");

    let anchors = ProofTrustAnchors::new(vec![
        TrustedProofKey::new(b"ML-DSA-87".to_vec(), device_kp.public().mldsa().to_vec())
            .expect("device trusted key"),
        TrustedProofKey::new(b"ML-DSA-87".to_vec(), agent_kp.public().mldsa().to_vec())
            .expect("agent trusted key"),
    ])
    .expect("trust anchors");

    let owned_objects: BTreeMap<Vec<u8>, Vec<u8>> = base
        .closure_objects
        .iter()
        .map(|o| (o.object_id.to_vec(), o.bytes.clone()))
        .collect();
    let borrowed_objects: BTreeMap<[u8; 48], &[u8]> = base
        .closure_objects
        .iter()
        .map(|o| (o.object_id, o.bytes.as_slice()))
        .collect();

    // Valid at 120, valid at 140 -> Accepted.
    let ok = evaluate_decoded_verified_with_object_lookup_and_times(
        &decoded,
        120,
        Some(140),
        &borrowed_objects,
        &anchors,
    );
    assert!(
        matches!(ok, ProofVerdict::Accepted(_)),
        "expected Accepted, got {ok:?}"
    );

    // Valid at now_ms=120, delegation expired at caller_time=200 (warrant still valid until 300).
    let expected =
        sequential_two_timestamp_verdict(&decoded, 120, Some(200), &owned_objects, &anchors);
    let actual = evaluate_decoded_verified_with_object_lookup_and_times(
        &decoded,
        120,
        Some(200),
        &borrowed_objects,
        &anchors,
    );
    assert_eq!(actual, expected);
    assert!(matches!(
        actual,
        ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwDelegationRejected
    ));
}

#[test]
#[ignore = "manual 16 MiB retain benchmark"]
fn benchmark_retain_proof_set_16mib_future_evaluation_time() {
    let scope = scope_from_proof([0x01; 16], POSITIVE_PROOF);
    let fixture = signed_agent_proof_for_scope(&scope, 100, 200);
    let counter = Arc::new(CountingVerifier::default());
    let anchors = fixture.trust_anchors.clone().with_verifier(counter.clone());
    let (scopes, caller) = enrolled_scope(&scope, anchors);

    let existing_bytes: usize = fixture.proof_bytes.len()
        + fixture
            .closure_objects
            .iter()
            .map(|o| o.bytes.len())
            .sum::<usize>();
    let pad_len = (16 * 1024 * 1024) - existing_bytes - 4096;
    let pad_bytes = vec![0x5Au8; pad_len];
    let mut objects = fixture.closure_objects.clone();
    objects.push(ArchiveObjectInput {
        name: "objects/zzz-16mib-payload.bin".to_owned(),
        kind: ArchiveObjectKind::GitMapping,
        class: EvidenceClass::DependencyObjects,
        object_id: sha384(&pad_bytes),
        bytes: pad_bytes,
        in_declared_closure: false,
    });
    objects.sort_by(|l, r| l.name.cmp(&r.name));

    let input = ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: "objects/proof.ocp".to_owned(),
        proof_bytes: fixture.proof_bytes.clone(),
        objects,
        evaluation_time_ms: Some(150),
        object_roots: vec!["objects".to_owned()],
    };

    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::default();
    let req = HostedRequestId::new(b"bench-16mib".to_vec()).expect("req");
    let t0 = Instant::now();
    let outcome = archive
        .retain_proof_set(caller, &req, &input, 120, &scopes, &mut store)
        .expect("retain 16 MiB");
    let elapsed = t0.elapsed();
    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    assert_eq!(counter.batch_calls.load(Ordering::Relaxed), 1);
    eprintln!(
        "16 MiB retain_proof_set (evaluation_time_ms=150 > now_ms=120): elapsed={elapsed:?}, verify_signatures_batch_calls={}",
        counter.batch_calls.load(Ordering::Relaxed)
    );
}
