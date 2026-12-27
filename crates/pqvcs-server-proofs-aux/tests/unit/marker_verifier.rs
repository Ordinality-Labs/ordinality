use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_identity::action_v2::ActionV2;
use pqvcs_server_identity::authority_event::{self, EventType};
use pqvcs_server_ops_core::redacted::Redacted;
use pqvcs_server_ops_core::redaction::Redaction;
use pqvcs_server_proofs_core::object_role_closure::{MarkerProofFacts, MarkerSignatureVerifier};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;

// Feature: m4-server-core, Property V-RED-01..07/AT-C03: a redacted marker
// is proof only with a native signature and exact witnessed original and
// redaction evidence; missing evidence is incomplete, never proof.
use aws_lc_rs::digest::{digest, SHA384, SHA512};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{Ctx, SignedHeader};
use pqvcs_server_proofs_aux::marker_verifier::{
    verify_marker_evidence, MarkerEvidence, MarkerExternalFacts, MarkerVerifierError,
    MarkerVerifierErrorKind, MarkerVerifierInput, MarkerVerifierPins, OriginalCommitmentEvidence,
    VerifiedMarkerEvidence, WitnessedPayload,
};
use pqvcs_wire_test_support::rec_codec as e;

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL_LOG: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TARGET_LOG: [u8; 16] = [4; 16];
const REGION: &[u8] = b"eu-west-1";
const POLICY_EPOCH: u64 = 3;
const ORIGINAL_JSEQ: u64 = 10;
const AUTH_JSEQ: u64 = 20;
const LAST_STATUS_JSEQ: u64 = 30;
const JOURNAL_CUT: u64 = 64;
const GENERATION: u64 = 1;
const STATUS: u64 = 4;
const REASON: u64 = 1;
const SIG_ALG: &[u8] = b"ML-DSA-87";
const VALID_SIG: &[u8] = b"valid-marker-signature";
const ORIGINAL_PREIMAGE: &[u8] = b"original object commitment preimage";
const HEADER_PREIMAGE: &[u8] = b"original object header preimage";

fn native_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha384 => digest(&SHA384, bytes).as_ref().to_vec(),
        HashAlg::Sha512 => digest(&SHA512, bytes).as_ref().to_vec(),
    }
}

#[derive(Debug)]
struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(native_hash(alg, bytes))
    }
}

#[derive(Debug)]
struct NoHasher;

impl NativeHasher for NoHasher {
    fn hash(&self, _alg: HashAlg, _bytes: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[derive(Debug)]
struct AcceptSignatures;

impl MarkerSignatureVerifier for AcceptSignatures {
    fn verify_marker_signature(
        &self,
        marker: &Redacted,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(
            algorithm == SIG_ALG
                && signature == VALID_SIG
                && payload == marker.encode().unwrap().as_slice(),
        )
    }
}

#[derive(Debug)]
struct RejectSignatures;

impl MarkerSignatureVerifier for RejectSignatures {
    fn verify_marker_signature(
        &self,
        _marker: &Redacted,
        _payload: &[u8],
        _algorithm: &[u8],
        _signature: &[u8],
    ) -> Option<bool> {
        Some(false)
    }
}

static HASHER: TestHasher = TestHasher;
static NO_HASHER: NoHasher = NoHasher;
static ACCEPT: AcceptSignatures = AcceptSignatures;
static REJECT: RejectSignatures = RejectSignatures;

fn typed_id(bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: native_hash(HashAlg::Sha384, bytes),
    }
}

fn strict_header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: SIG_ALG.to_vec(),
        key_ids: vec![[0x4e; 48]],
        profile_offset: 0,
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: DOMAIN,
        journal: JOURNAL_LOG,
        repo: Some(REPO),
        target_log: TARGET_LOG,
        policy_epoch: POLICY_EPOCH,
    }
}

fn action_payload(original: &TypedId) -> Vec<u8> {
    ActionV2 {
        signed_header: strict_header(),
        domain: DOMAIN,
        repo_log: TARGET_LOG,
        action_type: 1,
        actor_key: [9; 48],
        device_or_workload: b"device".to_vec(),
        delegation: Vec::new(),
        run: Vec::new(),
        scope: pqvcs_server_identity::action_v2::Scope {
            repo_id: REPO,
            paths: Vec::new(),
        },
        base_index: 0,
        base_entry: Vec::new(),
        inputs: Vec::new(),
        outputs: vec![original.clone()],
        intent: None,
        client_time: 99,
    }
    .encode()
    .unwrap()
}

fn redaction_payload_with_generation(
    original: &TypedId,
    generation: u64,
    phase: u64,
    reason: u64,
    region: &[u8],
    prev_status_digest: Vec<u8>,
    auth_digest_ref: Vec<u8>,
) -> Vec<u8> {
    Redaction {
        header: strict_header(),
        ctx: ctx(),
        original: original.clone(),
        original_seq: ORIGINAL_JSEQ,
        generation,
        phase,
        reason,
        region: region.to_vec(),
        prev_status_digest,
        auth_digest_ref,
        observed_cut: JOURNAL_CUT,
        copy_rows: Vec::new(),
        phase_offset: 0,
    }
    .encode()
    .unwrap()
}

fn redaction_payload(
    original: &TypedId,
    phase: u64,
    reason: u64,
    region: &[u8],
    prev_status_digest: Vec<u8>,
    auth_digest_ref: Vec<u8>,
) -> Vec<u8> {
    redaction_payload_with_generation(
        original,
        GENERATION,
        phase,
        reason,
        region,
        prev_status_digest,
        auth_digest_ref,
    )
}

fn marker_payload(
    original: &TypedId,
    original_header: &TypedId,
    authorization: &TypedId,
) -> Vec<u8> {
    Redacted {
        header: strict_header(),
        ctx: ctx(),
        original: original.clone(),
        original_jseq: ORIGINAL_JSEQ,
        original_header: original_header.clone(),
        redaction_authorization: authorization.clone(),
        tombstone_generation: GENERATION,
        status: STATUS,
        reason_code: REASON,
        region: REGION.to_vec(),
        signer_key_offset: 0,
        original_alg_offset: 0,
    }
    .encode()
    .unwrap()
}

fn projection_event(event_type: EventType, seq: u64, subject_payload: &[u8]) -> Vec<u8> {
    let candidate = native_hash(HashAlg::Sha384, subject_payload);
    let zero = [0u8; 48];
    let (expected_head, new_head) = if event_type == EventType::RepoAccepted {
        ([0x71; 48], [0x72; 48])
    } else {
        (zero, zero)
    };
    [
        authority_event::TAG.to_vec(),
        e::u(event_type as u64),
        e::b(&DOMAIN),
        e::u(seq),
        e::b(&[0x70; 48]),
        e::b(&JOURNAL_LOG),
        e::b(&[0x52; 16]),
        e::b(&[0x53; 48]),
        e::b(&candidate),
        e::b(&REPO),
        e::b(&expected_head),
        e::b(&new_head),
        e::u(7),
        e::b(&[0x54; 48]),
        e::u(9),
        e::b(&[0x55; 48]),
        e::b(&[0x56; 48]),
        e::b(&[0x57; 48]),
        e::b(&[0x58; 48]),
        e::b(&[0x59; 48]),
        e::b(&[0x5a; 48]),
        e::u(1234),
    ]
    .concat()
}

struct Fixture {
    original: TypedId,
    original_header: TypedId,
    authorization_id: TypedId,
    action_payload: Vec<u8>,
    original_event: Vec<u8>,
    authorization_payload: Vec<u8>,
    authorization_event: Vec<u8>,
    status_payload: Vec<u8>,
    status_event: Vec<u8>,
    marker_payload: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let original = typed_id(ORIGINAL_PREIMAGE);
        let original_header = typed_id(HEADER_PREIMAGE);
        let action_payload = action_payload(&original);
        let original_event =
            projection_event(EventType::RepoAccepted, ORIGINAL_JSEQ, &action_payload);
        let authorization_payload =
            redaction_payload(&original, 1, REASON, REGION, Vec::new(), Vec::new());
        let authorization_id = typed_id(&authorization_payload);
        let authorization_event = projection_event(
            EventType::RedactionCommitted,
            AUTH_JSEQ,
            &authorization_payload,
        );
        let auth_digest = native_hash(HashAlg::Sha384, &authorization_payload);
        let status_payload = redaction_payload(
            &original,
            3,
            REASON,
            REGION,
            auth_digest.clone(),
            auth_digest,
        );
        let status_event = projection_event(
            EventType::RedactionCommitted,
            LAST_STATUS_JSEQ,
            &status_payload,
        );
        let marker_payload = marker_payload(&original, &original_header, &authorization_id);
        Self {
            original,
            original_header,
            authorization_id,
            action_payload,
            original_event,
            authorization_payload,
            authorization_event,
            status_payload,
            status_event,
            marker_payload,
        }
    }

    fn evidence(&self) -> MarkerEvidence<'_> {
        MarkerEvidence {
            original: Some(OriginalCommitmentEvidence {
                witnessed: WitnessedPayload {
                    journal_event: &self.original_event,
                    subject_payload: &self.action_payload,
                },
                original_header_preimage: Some(HEADER_PREIMAGE),
            }),
            authorization: Some(WitnessedPayload {
                journal_event: &self.authorization_event,
                subject_payload: &self.authorization_payload,
            }),
            latest_status: Some(WitnessedPayload {
                journal_event: &self.status_event,
                subject_payload: &self.status_payload,
            }),
        }
    }

    fn input<'a>(&'a self, profiles: &'a ProfileSet) -> MarkerVerifierInput<'a> {
        MarkerVerifierInput {
            marker: &self.marker_payload,
            signature_algorithm: SIG_ALG,
            signature: VALID_SIG,
            original_jseq: ORIGINAL_JSEQ,
            auth_jseq: AUTH_JSEQ,
            last_status_jseq: LAST_STATUS_JSEQ,
            profiles,
            pins: MarkerVerifierPins {
                domain: DOMAIN,
                journal_log: JOURNAL_LOG,
                repo: REPO,
                target_log: TARGET_LOG,
                native_hash: HashAlg::Sha384,
                region: REGION,
                journal_cut_size: JOURNAL_CUT,
            },
            hasher: &HASHER,
            marker_signatures: &ACCEPT,
            external_facts: MarkerExternalFacts::PERMITTED,
            evidence: self.evidence(),
        }
    }
}

fn refusal(
    result: Result<VerifiedMarkerEvidence, MarkerVerifierError>,
    kind: MarkerVerifierErrorKind,
    field: &'static str,
) {
    let error = result.expect_err("verification must refuse");
    assert_eq!(error.kind, kind);
    assert_eq!(error.field, field);
}

#[test]
fn v_red_01_native_signed_marker_with_witnessed_evidence_verifies() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();
    let verified = verify_marker_evidence(&fixture.input(&profiles)).unwrap();

    assert_eq!(verified.marker.original, fixture.original);
    assert_eq!(verified.authorization_payload, fixture.authorization_id);
    assert!(verified.proof_facts.original_commitment_witnessed);
    assert_eq!(verified.proof_facts.original_jseq, ORIGINAL_JSEQ);
    assert_eq!(verified.proof_facts.auth_jseq, AUTH_JSEQ);
    assert_eq!(verified.proof_facts.last_status_jseq, LAST_STATUS_JSEQ);
    assert_eq!(verified.proof_facts.signer_key_ids, vec![[0x4e; 48]]);
}

#[test]
fn v_red_02_missing_input_is_incomplete_not_redacted_proof() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();

    for (clear, field) in [
        (0u8, "originalEvidence"),
        (1u8, "redactionEvidence"),
        (2u8, "statusEvidence"),
    ] {
        let mut input = fixture.input(&profiles);
        match clear {
            0 => input.evidence.original = None,
            1 => input.evidence.authorization = None,
            _ => input.evidence.latest_status = None,
        }
        refusal(
            verify_marker_evidence(&input),
            MarkerVerifierErrorKind::Incomplete,
            field,
        );
    }

    let mut missing_header = fixture.input(&profiles);
    if let Some(original) = missing_header.evidence.original.as_mut() {
        original.original_header_preimage = None;
    }
    refusal(
        verify_marker_evidence(&missing_header),
        MarkerVerifierErrorKind::Incomplete,
        "originalHeader",
    );

    let mut short_cut = fixture.input(&profiles);
    short_cut.pins.journal_cut_size = LAST_STATUS_JSEQ;
    refusal(
        verify_marker_evidence(&short_cut),
        MarkerVerifierErrorKind::Incomplete,
        "journalCut",
    );
}

#[test]
fn v_red_03_native_signature_profile_and_usage_are_required() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();

    let mut wrong_algorithm = fixture.input(&profiles);
    wrong_algorithm.signature_algorithm = b"ML-DSA-44";
    refusal(
        verify_marker_evidence(&wrong_algorithm),
        MarkerVerifierErrorKind::ScopeMismatch,
        "sigAlg",
    );

    let mut bad_signature = fixture.input(&profiles);
    bad_signature.signature = b"not-the-valid-signature";
    refusal(
        verify_marker_evidence(&bad_signature),
        MarkerVerifierErrorKind::ScopeMismatch,
        "sig",
    );

    let mut rejecting = fixture.input(&profiles);
    rejecting.marker_signatures = &REJECT;
    refusal(
        verify_marker_evidence(&rejecting),
        MarkerVerifierErrorKind::ScopeMismatch,
        "sig",
    );

    for (mutate, field) in [
        (0u8, "signerCertificate"),
        (1u8, "markerUsage"),
        (2u8, "distinctHumanAuthorization"),
    ] {
        let mut input = fixture.input(&profiles);
        match mutate {
            0 => input.external_facts.signer_certificate_valid = false,
            1 => input.external_facts.marker_usage_enrolled = false,
            _ => input.external_facts.distinct_human_authorization = false,
        }
        refusal(
            verify_marker_evidence(&input),
            MarkerVerifierErrorKind::ScopeMismatch,
            field,
        );
    }

    let strict_only = ProfileSet::singleton(Profile::Default);
    refusal(
        verify_marker_evidence(&fixture.input(&strict_only)),
        MarkerVerifierErrorKind::NotEnabled,
        "marker.profile",
    );
}

#[test]
fn v_red_04_original_evidence_mutants_fail_exactly() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();

    let mut wrong_type = fixture.input(&profiles);
    if let Some(original) = wrong_type.evidence.original.as_mut() {
        original.witnessed.journal_event = &fixture.authorization_event;
    }
    refusal(
        verify_marker_evidence(&wrong_type),
        MarkerVerifierErrorKind::InvalidValue,
        "originalEvidence.event",
    );

    let wrong_seq_event = projection_event(
        EventType::RepoAccepted,
        ORIGINAL_JSEQ + 1,
        &fixture.action_payload,
    );
    let mut wrong_seq = fixture.input(&profiles);
    wrong_seq.evidence.original = Some(OriginalCommitmentEvidence {
        witnessed: WitnessedPayload {
            journal_event: &wrong_seq_event,
            subject_payload: &fixture.action_payload,
        },
        original_header_preimage: Some(HEADER_PREIMAGE),
    });
    refusal(
        verify_marker_evidence(&wrong_seq),
        MarkerVerifierErrorKind::ScopeMismatch,
        "event.seq",
    );

    let mut changed_action = fixture.action_payload.clone();
    let last = changed_action.len() - 1;
    changed_action[last] ^= 1;
    let mut wrong_candidate = fixture.input(&profiles);
    wrong_candidate.evidence.original = Some(OriginalCommitmentEvidence {
        witnessed: WitnessedPayload {
            journal_event: &fixture.original_event,
            subject_payload: &changed_action,
        },
        original_header_preimage: Some(HEADER_PREIMAGE),
    });
    refusal(
        verify_marker_evidence(&wrong_candidate),
        MarkerVerifierErrorKind::ScopeMismatch,
        "event.candidate",
    );

    let foreign_output = typed_id(b"not the original object");
    let foreign_action = action_payload(&foreign_output);
    let foreign_event = projection_event(EventType::RepoAccepted, ORIGINAL_JSEQ, &foreign_action);
    let mut wrong_output = fixture.input(&profiles);
    wrong_output.evidence.original = Some(OriginalCommitmentEvidence {
        witnessed: WitnessedPayload {
            journal_event: &foreign_event,
            subject_payload: &foreign_action,
        },
        original_header_preimage: Some(HEADER_PREIMAGE),
    });
    refusal(
        verify_marker_evidence(&wrong_output),
        MarkerVerifierErrorKind::ScopeMismatch,
        "originalCommitment",
    );

    let mut wrong_header = fixture.input(&profiles);
    wrong_header.evidence.original = Some(OriginalCommitmentEvidence {
        witnessed: WitnessedPayload {
            journal_event: &fixture.original_event,
            subject_payload: &fixture.action_payload,
        },
        original_header_preimage: Some(b"different header preimage"),
    });
    refusal(
        verify_marker_evidence(&wrong_header),
        MarkerVerifierErrorKind::ScopeMismatch,
        "originalHeader",
    );
}

#[test]
fn v_red_05_redaction_authorization_mutants_fail_exactly() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();

    let wrong_generation_payload = redaction_payload_with_generation(
        &fixture.original,
        GENERATION + 1,
        1,
        REASON,
        REGION,
        Vec::new(),
        Vec::new(),
    );
    let wrong_generation_event = projection_event(
        EventType::RedactionCommitted,
        AUTH_JSEQ,
        &wrong_generation_payload,
    );
    let mut wrong_generation = fixture.input(&profiles);
    wrong_generation.evidence.authorization = Some(WitnessedPayload {
        journal_event: &wrong_generation_event,
        subject_payload: &wrong_generation_payload,
    });
    refusal(
        verify_marker_evidence(&wrong_generation),
        MarkerVerifierErrorKind::ScopeMismatch,
        "redaction.generation",
    );

    let phase2 = redaction_payload(
        &fixture.original,
        2,
        REASON,
        REGION,
        vec![0x61; 48],
        vec![0x62; 48],
    );
    let phase2_event = projection_event(EventType::RedactionCommitted, AUTH_JSEQ, &phase2);
    let phase2_id = typed_id(&phase2);
    let phase2_marker_payload =
        marker_payload(&fixture.original, &fixture.original_header, &phase2_id);
    let mut wrong_phase = fixture.input(&profiles);
    wrong_phase.marker = &phase2_marker_payload;
    wrong_phase.evidence.authorization = Some(WitnessedPayload {
        journal_event: &phase2_event,
        subject_payload: &phase2,
    });
    refusal(
        verify_marker_evidence(&wrong_phase),
        MarkerVerifierErrorKind::InvalidValue,
        "authorization.phase",
    );

    let wrong_seq_event = projection_event(
        EventType::RedactionCommitted,
        AUTH_JSEQ + 1,
        &fixture.authorization_payload,
    );
    let mut wrong_seq = fixture.input(&profiles);
    wrong_seq.evidence.authorization = Some(WitnessedPayload {
        journal_event: &wrong_seq_event,
        subject_payload: &fixture.authorization_payload,
    });
    refusal(
        verify_marker_evidence(&wrong_seq),
        MarkerVerifierErrorKind::ScopeMismatch,
        "event.seq",
    );

    let unrelated_authorization = typed_id(b"unrelated authorization payload");
    let wrong_marker_payload = marker_payload(
        &fixture.original,
        &fixture.original_header,
        &unrelated_authorization,
    );
    let mut wrong_marker = fixture.input(&profiles);
    wrong_marker.marker = &wrong_marker_payload;
    refusal(
        verify_marker_evidence(&wrong_marker),
        MarkerVerifierErrorKind::ScopeMismatch,
        "redactionAuthorization",
    );
}

#[test]
fn v_red_06_status_region_scope_and_owner_facts_fail_exactly() {
    let fixture = Fixture::new();
    let profiles = ProfileSet::all();
    let auth_digest = native_hash(HashAlg::Sha384, &fixture.authorization_payload);

    let wrong_region_payload = redaction_payload(
        &fixture.original,
        3,
        REASON,
        b"us-east-1",
        auth_digest.clone(),
        auth_digest.clone(),
    );
    let wrong_region_event = projection_event(
        EventType::RedactionCommitted,
        LAST_STATUS_JSEQ,
        &wrong_region_payload,
    );
    let mut wrong_region = fixture.input(&profiles);
    wrong_region.evidence.latest_status = Some(WitnessedPayload {
        journal_event: &wrong_region_event,
        subject_payload: &wrong_region_payload,
    });
    refusal(
        verify_marker_evidence(&wrong_region),
        MarkerVerifierErrorKind::ScopeMismatch,
        "redaction.region",
    );

    let wrong_reason_payload = redaction_payload(
        &fixture.original,
        3,
        REASON + 1,
        REGION,
        auth_digest.clone(),
        auth_digest,
    );
    let wrong_reason_event = projection_event(
        EventType::RedactionCommitted,
        LAST_STATUS_JSEQ,
        &wrong_reason_payload,
    );
    let mut wrong_reason = fixture.input(&profiles);
    wrong_reason.evidence.latest_status = Some(WitnessedPayload {
        journal_event: &wrong_reason_event,
        subject_payload: &wrong_reason_payload,
    });
    refusal(
        verify_marker_evidence(&wrong_reason),
        MarkerVerifierErrorKind::ScopeMismatch,
        "statusEvidence.reason",
    );

    for (mutate, field) in [
        (0u8, "policy"),
        (1u8, "legalhold"),
        (2u8, "purgeReplay"),
        (3u8, "purposeAcl"),
    ] {
        let mut input = fixture.input(&profiles);
        match mutate {
            0 => input.external_facts.policy_permits_redaction = false,
            1 => input.external_facts.legalhold_permits_status = false,
            2 => input.external_facts.purge_events_replayed = false,
            _ => input.external_facts.purpose_acl_permitted = false,
        }
        refusal(
            verify_marker_evidence(&input),
            MarkerVerifierErrorKind::ScopeMismatch,
            field,
        );
    }

    let mut wrong_order = fixture.input(&profiles);
    wrong_order.auth_jseq = LAST_STATUS_JSEQ + 1;
    wrong_order.last_status_jseq = LAST_STATUS_JSEQ;
    refusal(
        verify_marker_evidence(&wrong_order),
        MarkerVerifierErrorKind::MonotonicityViolation,
        "evidenceOrder",
    );

    let mut no_hash = fixture.input(&profiles);
    no_hash.hasher = &NO_HASHER;
    refusal(
        verify_marker_evidence(&no_hash),
        MarkerVerifierErrorKind::NotEnabled,
        "originalEvidence.payload",
    );
}

#[test]
fn v_red_07_at_c03_exact_facts_are_required_for_closure_composition() {
    use pqvcs_server_ops_core::redacted::{CapsuleItem, CapsuleVariant};
    use pqvcs_server_proofs_core::native_role_paths::{
        HistoricalInclusionNeed, HistoricalPathNeed,
    };
    use pqvcs_server_proofs_core::object_role_closure::{
        verify_object_role_closure, ObjectClosureErrorKind, ObjectClosureInput, ObjectClosurePins,
        VerifiedObjectRole,
    };
    use pqvcs_wire::capsule::{Capsule, Manifest, Section, SubjectKind};

    fn closure_error(
        result: Result<
            pqvcs_server_proofs_core::object_role_closure::VerifiedObjectClosure,
            pqvcs_server_proofs_core::object_role_closure::ObjectClosureError,
        >,
        kind: ObjectClosureErrorKind,
        field: &'static str,
    ) {
        let error = result.expect_err("closure must refuse");
        assert_eq!(error.kind, kind);
        assert_eq!(error.field, field);
    }

    let fixture = Fixture::new();
    let profiles = ProfileSet::all();
    let verified = verify_marker_evidence(&fixture.input(&profiles)).unwrap();
    let facts = vec![verified.proof_facts.clone()];

    let item = CapsuleItem {
        original: fixture.original.clone(),
        variant: CapsuleVariant::Marker {
            marker: fixture.marker_payload.clone(),
            sig_alg: SIG_ALG.to_vec(),
            sig: VALID_SIG.to_vec(),
            original_jseq: ORIGINAL_JSEQ,
            auth_jseq: AUTH_JSEQ,
            last_status_jseq: LAST_STATUS_JSEQ,
        },
    };
    let encoded_item = item.encode().unwrap();
    let section_items = [encoded_item];
    let manifest = Manifest {
        subject_kind: SubjectKind::Land,
        domain: DOMAIN,
        repo: REPO,
        subject: (b"sha384".to_vec(), vec![0x51; 48]),
        result: (b"sha384".to_vec(), vec![0x52; 48]),
        seq: 42,
        index: 7,
        objects: vec![(b"sha384".to_vec(), fixture.original.digest.clone())],
        statements: Vec::new(),
    };
    let capsule = Capsule {
        manifest_bytes: b"manifest",
        manifest,
        manifest_hash: [0; 48],
        manifest_hash_at: 0,
        sections: vec![Section {
            kind: pqvcs_server_proofs_core::object_role_closure::OBJECT_SECTION,
            items: section_items.iter().map(Vec::as_slice).collect(),
        }],
    };
    let checkpoint = typed_id(b"journal checkpoint");
    let closure_pins = ObjectClosurePins {
        native_hash: HashAlg::Sha384,
        journal_log: JOURNAL_LOG,
        target_log: TARGET_LOG,
        region: REGION,
        regional_markers_enabled: true,
        journal_cut_size: JOURNAL_CUT,
        journal_checkpoint: checkpoint.clone(),
    };
    fn inclusion<'x>(checkpoint: &TypedId, index: u64, bytes: &'x [u8]) -> HistoricalPathNeed<'x> {
        HistoricalPathNeed::Inclusion(HistoricalInclusionNeed {
            log: JOURNAL_LOG,
            head_payload: checkpoint.clone(),
            index,
            size: JOURNAL_CUT,
            leaf: bytes,
        })
    }

    fn make_closure_input<'x>(
        capsule: &'x Capsule<'x>,
        profiles: &'x ProfileSet,
        pins: ObjectClosurePins<'x>,
        facts: &'x [MarkerProofFacts],
        paths: &'x [HistoricalPathNeed<'x>],
    ) -> ObjectClosureInput<'x> {
        ObjectClosureInput {
            capsule,
            profiles,
            pins,
            export_permitted: true,
            hasher: &HASHER,
            marker_signatures: &ACCEPT,
            marker_facts: facts,
            historical_paths: paths,
        }
    }

    let paths = vec![
        inclusion(&checkpoint, ORIGINAL_JSEQ, &fixture.original_event),
        inclusion(&checkpoint, AUTH_JSEQ, &fixture.authorization_event),
        inclusion(&checkpoint, LAST_STATUS_JSEQ, &fixture.status_event),
    ];
    let closure_input =
        make_closure_input(&capsule, &profiles, closure_pins.clone(), &facts, &paths);
    let closure = verify_object_role_closure(&closure_input).unwrap();
    assert_eq!(closure.raw_count, 0);
    assert_eq!(closure.redacted_count, 1);
    assert_eq!(closure.objects.len(), 1);
    assert_eq!(
        closure.objects[0].role,
        VerifiedObjectRole::RedactedCommitment
    );
    assert_eq!(closure.objects[0].redaction_status, Some(STATUS));

    let mut wrong_generation = facts.clone();
    wrong_generation[0].tombstone_generation = GENERATION + 1;
    let bad_input = make_closure_input(
        &capsule,
        &profiles,
        closure_pins.clone(),
        &wrong_generation,
        &paths,
    );
    closure_error(
        verify_object_role_closure(&bad_input),
        ObjectClosureErrorKind::ScopeMismatch,
        "markerFacts.tombstoneGeneration",
    );

    let no_facts_input = make_closure_input(&capsule, &profiles, closure_pins.clone(), &[], &paths);
    closure_error(
        verify_object_role_closure(&no_facts_input),
        ObjectClosureErrorKind::Incomplete,
        "markerFacts",
    );

    let missing_status_witness = Vec::from(&paths[0..2]);
    let no_witness_input = make_closure_input(
        &capsule,
        &profiles,
        closure_pins.clone(),
        &facts,
        &missing_status_witness,
    );
    closure_error(
        verify_object_role_closure(&no_witness_input),
        ObjectClosureErrorKind::Incomplete,
        "witness",
    );
}
