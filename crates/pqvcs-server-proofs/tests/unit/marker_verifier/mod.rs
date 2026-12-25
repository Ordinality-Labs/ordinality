use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_identity::action_v2::ActionV2;
use pqvcs_server_identity::authority_event::{self, EventType};
use pqvcs_server_ops::redacted::Redacted;
use pqvcs_server_ops::redaction::Redaction;
use pqvcs_server_proofs::object_role_closure::{MarkerProofFacts, MarkerSignatureVerifier};
use pqvcs_server_proofs::proof_preimage::NativeHasher;

// Feature: m4-server-core, Property V-RED-01..07/AT-C03: a redacted marker
// is proof only with a native signature and exact witnessed original and
// redaction evidence; missing evidence is incomplete, never proof.
use aws_lc_rs::digest::{digest, SHA384, SHA512};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{Ctx, SignedHeader};
use pqvcs_server_proofs::marker_verifier::{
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

mod part1;
