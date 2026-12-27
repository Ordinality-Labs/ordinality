use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_foundation::wire::Reader;
use pqvcs_server_identity::authority_event::{self, AuthorityEvent, Body, EventType};
use pqvcs_server_identity::endorsement::Package;
use pqvcs_server_ops_core::envelope_v2::{self, NativeHash};
use pqvcs_server_ops_core::land_receipt::{self, ReceiptPin};
use pqvcs_server_proofs_core::projected_carrier::CarrierKind;
use pqvcs_server_proofs_core::proof_preimage::{NativeHasher, PreimageForm};
use pqvcs_wire::capsule::{Capsule, Id as CapsuleId, SubjectKind};

// Feature: m4-server-core, Property AT-08/AT-C18: manifest subject replay binds sections 1 and 2
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_proofs_core::manifest_subject_replay::{
    decode_package_list, encode_stored_record, replay_subject, ArtifactPromotionFacts, LandReplay,
    SubjectReplayErrorKind, SubjectReplayInput, SubjectSignatureFacts, ARTIFACTSUBJECT_TAG,
};
use pqvcs_server_proofs_core::proof_preimage::PreimageItem;
use pqvcs_wire::capsule;
use pqvcs_wire_test_support::wire as e;

const DOMAIN: [u8; 16] = [0xd0; 16];
const REPO: [u8; 16] = [0xa0; 16];
const JOURNAL: [u8; 16] = [0x10; 16];
const REPO_LOG: [u8; 16] = [0x11; 16];
const ACTOR: [u8; 48] = [0x70; 48];
const SEQ: u64 = 41;
const INDEX: u64 = 6;
const ALG: &[u8] = b"ML-DSA-87";

fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; alg.width()];
    for (i, byte) in bytes.iter().enumerate() {
        let slot = i % alg.width();
        out[slot] ^= byte.rotate_left((i % 8) as u32);
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte ^= (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    out
}

fn hasher() -> impl NativeHasher {
    |alg: HashAlg, bytes: &[u8]| Some(fake_hash(alg, bytes))
}

fn sh_strict(key: [u8; 48]) -> Vec<u8> {
    let mut out = e::b(b"pqvcs-profile-strict-v1");
    out.extend(e::b(ALG));
    out.extend(e::list(&[e::b(&key)]));
    out
}

fn id(digest: &[u8]) -> CapsuleId {
    (b"sha384".to_vec(), digest.to_vec())
}

fn id_bytes(id: &CapsuleId) -> Vec<u8> {
    let mut out = e::b(&id.0);
    out.extend(e::b(&id.1));
    out
}

fn package(role: Role, signer: [u8; 48], sig_fill: u8) -> Package {
    Package {
        role,
        signer: Digest48::from_array(signer),
        sig_alg: ALG.to_vec(),
        sig: vec![sig_fill; 24],
    }
}

fn envelope_bytes(
    index: u64,
    seq: u64,
    entry_id: &[u8],
    signature_hash: &[u8],
    prev_entry_hash: &[u8],
) -> Vec<u8> {
    let mut out = envelope_v2::TAG.to_vec();
    out.extend(e::u(index));
    out.extend(e::b(prev_entry_hash));
    out.extend(e::b(entry_id));
    out.extend(e::b(signature_hash));
    out.extend(e::u(1_700_000_000_000));
    out.extend(e::u(4));
    out.extend(e::b(b""));
    out.extend(e::d(0xd0));
    out.extend(e::d(0x10));
    out.extend(e::u(seq));
    out.extend(e::d(0xa0));
    out.extend(e::b(b""));
    out.extend(e::b(&[0x05; 48]));
    out.extend(e::b(&[0x06; 48]));
    out.extend(e::b(&[0x07; 48]));
    out.extend(e::u(5));
    out.extend(e::b(&[0x08; 48]));
    out
}

#[allow(clippy::too_many_arguments)]
fn projection_event(
    event_type: EventType,
    seq: u64,
    candidate: &[u8],
    envelope_digest: &[u8],
    actor: [u8; 48],
    expected_head: [u8; 48],
    new_head: [u8; 48],
) -> Vec<u8> {
    let mut out = authority_event::TAG.to_vec();
    out.extend(e::u(match event_type {
        EventType::RepoAccepted => 2,
        EventType::ArtifactAccepted => 3,
        _ => 0,
    }));
    out.extend(e::d(0xd0));
    out.extend(e::u(seq));
    out.extend(e::b(&[0x30; 48]));
    out.extend(e::d(0x10));
    out.extend(e::d(0xcc));
    out.extend(e::b(&actor));
    out.extend(e::b(candidate));
    out.extend(e::d(0xa0));
    out.extend(e::b(&expected_head));
    out.extend(e::b(&new_head));
    out.extend(e::u(INDEX));
    out.extend(e::b(envelope_digest));
    out.extend(e::u(5));
    out.extend(e::b(&[0x08; 48]));
    out.extend(e::b(&[0x06; 48]));
    out.extend(e::b(&[0x31; 48]));
    out.extend(e::b(&[0x32; 48]));
    out.extend(e::b(&[0x33; 48]));
    out.extend(e::b(&[0x34; 48]));
    out.extend(e::u(1_700_000_000_001));
    out
}

fn stored_record(envelope: &[u8], payload: &[u8], packages: &[Package]) -> Vec<u8> {
    encode_stored_record(envelope, payload, packages).expect("test record")
}

fn section6_item(seq: u64, subject: &CapsuleId, record: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(record);
    let envelope = r.b("envelope").expect("envelope").to_vec();
    let payload = r.b("payload").expect("payload").to_vec();
    let packages =
        decode_package_list(record.get(r.pos()..).expect("package tail")).expect("packages");
    PreimageItem {
        seq,
        form: PreimageForm::ProjectedEntry,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: subject.1.clone(),
        },
        payload,
        envelope,
        packages,
        evidence: Vec::new(),
    }
    .encode()
    .expect("section6 item")
}

fn section_body(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = (items.len() as u32).to_be_bytes().to_vec();
    for item in items {
        out.extend(e::b(item));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn capsule_bytes(
    kind: SubjectKind,
    subject: &CapsuleId,
    result: &CapsuleId,
    objects: Vec<CapsuleId>,
    section1: Vec<Vec<u8>>,
    section2: Vec<u8>,
    section6: Vec<u8>,
) -> Vec<u8> {
    let mut manifest = e::u(match kind {
        SubjectKind::Land => 1,
        SubjectKind::Artifact => 2,
    });
    manifest.extend(e::d(0xd0));
    manifest.extend(e::d(0xa0));
    manifest.extend(id_bytes(subject));
    manifest.extend(id_bytes(result));
    manifest.extend(e::u(SEQ));
    manifest.extend(e::u(INDEX));
    manifest.extend((objects.len() as u32).to_be_bytes());
    for object in &objects {
        manifest.extend(id_bytes(object));
    }
    manifest.extend(0u32.to_be_bytes());

    let mut out = capsule::TAG.to_vec();
    out.extend(e::u(2));
    out.extend(e::b(&manifest));
    out.extend(e::b(&[0x99; 48]));
    out.extend(12u32.to_be_bytes());
    for kind in 1u64..=12 {
        out.extend(e::u(kind));
        let body = match kind {
            1 => section_body(&section1),
            2 => section_body(std::slice::from_ref(&section2)),
            6 => section_body(std::slice::from_ref(&section6)),
            _ => section_body(&[]),
        };
        out.extend(e::b(&body));
    }
    out
}

fn artifact_payload(object_digest: &[u8]) -> Vec<u8> {
    let mut out = ARTIFACTSUBJECT_TAG.to_vec();
    out.extend(sh_strict(ACTOR));
    out.extend(e::b(ALG));
    out.extend(e::b(b"public-key"));
    out.extend(id_bytes(&id(object_digest)));
    out.extend(e::u(123));
    for _ in 0..5 {
        out.extend(e::b(b""));
    }
    out.extend(e::u(1_700_000_000_000));
    out
}

struct ArtifactFixture {
    payload: Vec<u8>,
    subject: CapsuleId,
    result: CapsuleId,
    envelope: Vec<u8>,
    record: Vec<u8>,
    event: Vec<u8>,
    section6: Vec<u8>,
}

fn artifact_fixture() -> ArtifactFixture {
    artifact_fixture_with(true, ACTOR)
}

fn artifact_fixture_with(include_role9: bool, promotion_signer: [u8; 48]) -> ArtifactFixture {
    let object = fake_hash(HashAlg::Sha384, b"artifact-content");
    let payload = artifact_payload(&object);
    let subject_digest = fake_hash(HashAlg::Sha384, &payload);
    let subject = id(&subject_digest);
    let result = id(&object);
    let mut packages = vec![package(Role::OriginalSubject, ACTOR, 1)];
    if include_role9 {
        packages.push(package(Role::ScopedArtifactPromotion, promotion_signer, 9));
    }
    let signature_hash = fake_hash(HashAlg::Sha384, &packages[0].sig);
    let envelope = envelope_bytes(INDEX, SEQ, &subject_digest, &signature_hash, &[0x01; 48]);
    let envelope_digest = fake_hash(HashAlg::Sha384, &envelope);
    let record = stored_record(&envelope, &payload, &packages);
    let event = projection_event(
        EventType::ArtifactAccepted,
        SEQ,
        &subject_digest,
        &envelope_digest,
        ACTOR,
        [0; 48],
        [0; 48],
    );
    let section6 = section6_item(SEQ, &subject, &record);
    ArtifactFixture {
        payload,
        subject,
        result,
        envelope,
        record,
        event,
        section6,
    }
}

fn section2(record: &[u8], event: &[u8]) -> Vec<u8> {
    let mut out = e::b(record);
    out.extend(e::b(event));
    out
}

fn artifact_input<'a>(
    capsule: &'a Capsule<'a>,
    profiles: &'a ProfileSet,
    hash: &'a dyn NativeHasher,
) -> SubjectReplayInput<'a> {
    SubjectReplayInput {
        capsule,
        profiles,
        native: NativeHash::Sha384,
        hasher: hash,
        signatures: SubjectSignatureFacts {
            primary_valid: true,
            endorsements_valid: true,
        },
        land: None,
        artifact_promotion: Some(ArtifactPromotionFacts {
            promotion_signature_valid: true,
            release_key_enrolled: true,
            exact_destination_scope: true,
            authorized_at_acceptance: true,
        }),
    }
}

fn decode_capsule(bytes: &[u8]) -> Capsule<'_> {
    capsule::decode(bytes).expect("capsule fixture")
}

#[test]
fn artifact_positive_replays_section2_and_binds_object() {
    let fixture = artifact_fixture();
    let bytes = capsule_bytes(
        SubjectKind::Artifact,
        &fixture.subject,
        &fixture.result,
        Vec::new(),
        Vec::new(),
        section2(&fixture.record, &fixture.event),
        fixture.section6.clone(),
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = artifact_input(&capsule, &profiles, &hash);
    let replayed = replay_subject(&input).expect("valid artifact replay");
    assert_eq!(replayed.kind, SubjectKind::Artifact);
    assert_eq!(replayed.carrier, CarrierKind::Flog);
    assert_eq!(
        replayed.artifact_object.expect("object").digest,
        fixture.result.1
    );
    assert!(replayed.receipt_envelope.is_none());
}

#[test]
fn artifact_on_repoaccepted_is_rejected_as_land() {
    let fixture = artifact_fixture();
    let subject_digest = fake_hash(HashAlg::Sha384, &fixture.payload);
    let envelope_digest = fake_hash(HashAlg::Sha384, &fixture.envelope);
    let wrong_event = projection_event(
        EventType::RepoAccepted,
        SEQ,
        &subject_digest,
        &envelope_digest,
        ACTOR,
        [1; 48],
        [2; 48],
    );
    let bytes = capsule_bytes(
        SubjectKind::Artifact,
        &fixture.subject,
        &fixture.result,
        Vec::new(),
        Vec::new(),
        section2(&fixture.record, &wrong_event),
        fixture.section6.clone(),
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = artifact_input(&capsule, &profiles, &hash);
    let error = replay_subject(&input).expect_err("artifact must not be a land");
    assert_eq!(error.kind, SubjectReplayErrorKind::ArtifactTreatedAsLand);
}

#[test]
fn artifact_missing_role9_is_rejected() {
    let fixture = artifact_fixture_with(false, ACTOR);
    let bytes = capsule_bytes(
        SubjectKind::Artifact,
        &fixture.subject,
        &fixture.result,
        Vec::new(),
        Vec::new(),
        section2(&fixture.record, &fixture.event),
        fixture.section6.clone(),
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = artifact_input(&capsule, &profiles, &hash);
    let error = replay_subject(&input).expect_err("missing role-9");
    assert_eq!(error.kind, SubjectReplayErrorKind::MissingScopedPromotion);
}

#[test]
fn artifact_role9_wrong_signer_is_rejected() {
    let fixture = artifact_fixture_with(true, [0x77; 48]);
    let bytes = capsule_bytes(
        SubjectKind::Artifact,
        &fixture.subject,
        &fixture.result,
        Vec::new(),
        Vec::new(),
        section2(&fixture.record, &fixture.event),
        fixture.section6.clone(),
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = artifact_input(&capsule, &profiles, &hash);
    let error = replay_subject(&input).expect_err("borrowed promotion key");
    assert_eq!(error.kind, SubjectReplayErrorKind::ScopeMismatch);
    assert_eq!(error.field, "role9.signer");
}

#[test]
fn artifact_object_must_not_enter_cas_registry() {
    let fixture = artifact_fixture();
    let bytes = capsule_bytes(
        SubjectKind::Artifact,
        &fixture.subject,
        &fixture.result,
        vec![fixture.result.clone()],
        Vec::new(),
        section2(&fixture.record, &fixture.event),
        fixture.section6.clone(),
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = artifact_input(&capsule, &profiles, &hash);
    let error = replay_subject(&input).expect_err("raw artifact digest in CAS list");
    assert_eq!(error.kind, SubjectReplayErrorKind::InvalidValue);
    assert_eq!(error.field, "artifactObject");
}

#[test]
fn changed_section6_container_is_rejected() {
    let fixture = artifact_fixture();
    let mut changed = fixture.record.clone();
    let len = changed.len();
    changed[len - 1] ^= 1;
    let changed_section6 = section6_item(SEQ, &fixture.subject, &changed);
    let bytes = capsule_bytes(
        SubjectKind::Artifact,
        &fixture.subject,
        &fixture.result,
        Vec::new(),
        Vec::new(),
        section2(&fixture.record, &fixture.event),
        changed_section6,
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = artifact_input(&capsule, &profiles, &hash);
    let error = replay_subject(&input).expect_err("section6 mismatch");
    assert!(
        error.kind == SubjectReplayErrorKind::ScopeMismatch
            || error.kind == SubjectReplayErrorKind::InvalidValue
    );
}

#[test]
fn artifact_unverified_scoped_promotion_is_rejected() {
    let fixture = artifact_fixture();
    let bytes = capsule_bytes(
        SubjectKind::Artifact,
        &fixture.subject,
        &fixture.result,
        Vec::new(),
        Vec::new(),
        section2(&fixture.record, &fixture.event),
        fixture.section6.clone(),
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let mut input = artifact_input(&capsule, &profiles, &hash);
    input.artifact_promotion = Some(ArtifactPromotionFacts {
        promotion_signature_valid: true,
        release_key_enrolled: true,
        exact_destination_scope: false,
        authorized_at_acceptance: true,
    });
    let error = replay_subject(&input).expect_err("unverified promotion scope");
    assert_eq!(error.kind, SubjectReplayErrorKind::ScopeMismatch);
    assert_eq!(error.field, "role9.scope");
}

#[test]
fn artifact_result_must_equal_statement_content_digest() {
    let fixture = artifact_fixture();
    let bytes = capsule_bytes(
        SubjectKind::Artifact,
        &fixture.subject,
        &id(&[0x44; 48]),
        Vec::new(),
        Vec::new(),
        section2(&fixture.record, &fixture.event),
        fixture.section6.clone(),
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = artifact_input(&capsule, &profiles, &hash);
    let error = replay_subject(&input).expect_err("wrong artifact object");
    assert_eq!(error.kind, SubjectReplayErrorKind::ScopeMismatch);
    assert_eq!(error.field, "artifactObject");
}

struct LandFixture {
    subject: CapsuleId,
    result: CapsuleId,
    record: Vec<u8>,
    event: Vec<u8>,
    section6: Vec<u8>,
    signed_receipt: Vec<u8>,
    seal_event: AuthorityEvent,
    prefix_root: Vec<u8>,
    pin: ReceiptPin,
}

fn receipt_payload(
    subject: &CapsuleId,
    tree: &CapsuleId,
    envelope_hash: &[u8],
    root: &[u8],
) -> Vec<u8> {
    let mut out = land_receipt::TAG.to_vec();
    out.extend(sh_strict([0x55; 48]));
    out.extend(e::d(0xd0));
    out.extend(e::d(0xa0));
    out.extend(e::d(0x10));
    out.extend(e::d(0x11));
    out.extend(e::u(SEQ));
    out.extend(e::u(INDEX));
    out.extend(id_bytes(subject));
    out.extend(id_bytes(tree));
    out.extend(id_bytes(&id(envelope_hash)));
    out.extend(e::u(SEQ + 1));
    out.extend(id_bytes(&id(root)));
    out.extend(e::b(&[0x66; 48]));
    out.extend(e::u(3));
    out.extend(e::u(1_700_000_000_000));
    out.extend(e::u(500));
    out.extend(e::u(1));
    out.extend(e::u(1));
    out
}

fn signed_receipt(payload: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = e::b(payload);
    out.extend(e::b(ALG));
    out.extend(e::b(signature));
    out
}

fn seal_event_bytes(seq: u64, land_seq: u64, receipt_envelope: &[u8]) -> Vec<u8> {
    let mut out = authority_event::TAG.to_vec();
    out.extend(e::u(10));
    out.extend(e::d(0xd0));
    out.extend(e::u(seq));
    out.extend(e::b(&[0x30; 48]));
    out.extend(e::u(land_seq));
    out.extend(e::b(receipt_envelope));
    out
}

fn land_fixture_with_tree(tree_digest: Vec<u8>) -> LandFixture {
    let payload = b"pqvcs/action/v2\0action-body".to_vec();
    let subject_digest = fake_hash(HashAlg::Sha384, &payload);
    let subject = id(&subject_digest);
    let result = id(&tree_digest);
    let packages = vec![package(Role::OriginalSubject, ACTOR, 1)];
    let signature_hash = fake_hash(HashAlg::Sha384, &packages[0].sig);
    let envelope = envelope_bytes(INDEX, SEQ, &subject_digest, &signature_hash, &[0x01; 48]);
    let envelope_digest = fake_hash(HashAlg::Sha384, &envelope);
    let record = stored_record(&envelope, &payload, &packages);
    let event = projection_event(
        EventType::RepoAccepted,
        SEQ,
        &subject_digest,
        &envelope_digest,
        ACTOR,
        [1; 48],
        [2; 48],
    );
    let section6 = section6_item(SEQ, &subject, &record);
    let prefix_root = vec![0x23; 48];
    let receipt = receipt_payload(&subject, &result, &envelope_digest, &prefix_root);
    let receipt_signature = vec![0x90; 32];
    let signed = signed_receipt(&receipt, &receipt_signature);
    let receipt_payload_hash = fake_hash(HashAlg::Sha384, &receipt);
    let receipt_sig_hash = fake_hash(HashAlg::Sha384, &receipt_signature);
    let receipt_envelope = envelope_bytes(
        INDEX + 1,
        SEQ + 1,
        &receipt_payload_hash,
        &receipt_sig_hash,
        &envelope_digest,
    );
    let seal_bytes = seal_event_bytes(SEQ + 1, SEQ, &receipt_envelope);
    let seal_event = authority_event::decode(&seal_bytes, &ProfileSet::all()).expect("seal");
    LandFixture {
        subject,
        result,
        record,
        event,
        section6,
        signed_receipt: signed,
        seal_event,
        prefix_root,
        pin: ReceiptPin {
            domain: DOMAIN,
            repo: REPO,
            journal_log: JOURNAL,
            repo_log: REPO_LOG,
        },
    }
}

fn land_input<'a>(
    capsule: &'a Capsule<'a>,
    profiles: &'a ProfileSet,
    hash: &'a dyn NativeHasher,
    fixture: &'a LandFixture,
    seal: Option<&'a AuthorityEvent>,
) -> SubjectReplayInput<'a> {
    SubjectReplayInput {
        capsule,
        profiles,
        native: NativeHash::Sha384,
        hasher: hash,
        signatures: SubjectSignatureFacts {
            primary_valid: true,
            endorsements_valid: true,
        },
        land: Some(LandReplay {
            receipt_pin: &fixture.pin,
            adjacent_seal: seal,
            prefix_root: &fixture.prefix_root,
            receipt_signature_valid: true,
        }),
        artifact_promotion: None,
    }
}

fn land_capsule(fixture: &LandFixture) -> Vec<u8> {
    capsule_bytes(
        SubjectKind::Land,
        &fixture.subject,
        &fixture.result,
        Vec::new(),
        vec![fixture.signed_receipt.clone()],
        section2(&fixture.record, &fixture.event),
        fixture.section6.clone(),
    )
}

#[test]
fn land_positive_replays_receipt_and_adjacent_seal() {
    let fixture = land_fixture_with_tree(vec![0x21; 48]);
    let bytes = land_capsule(&fixture);
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = land_input(
        &capsule,
        &profiles,
        &hash,
        &fixture,
        Some(&fixture.seal_event),
    );
    let replayed = replay_subject(&input).expect("valid land replay");
    assert_eq!(replayed.kind, SubjectKind::Land);
    assert_eq!(replayed.carrier, CarrierKind::Repo);
    assert!(replayed.receipt_envelope.is_some());
    assert_eq!(
        replayed.land_result.as_ref().map(|result| &result.digest),
        Some(&vec![0x21; 48])
    );

    use pqvcs_server_proofs_core::proof_composition::{ProofSubjectPin, ValidatedProofSection};
    let pin = ProofSubjectPin::from_manifest(&capsule.manifest, JOURNAL, REPO_LOG)
        .expect("fixture manifest pin");
    assert!(replayed.subject_matches(&pin));
    let mut wrong_result = pin.clone();
    wrong_result.result = TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0x22; 48],
    };
    assert!(!replayed.subject_matches(&wrong_result));
}

#[test]
fn land_without_adjacent_seal_is_rejected() {
    let fixture = land_fixture_with_tree(vec![0x21; 48]);
    let bytes = land_capsule(&fixture);
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = land_input(&capsule, &profiles, &hash, &fixture, None);
    let error = replay_subject(&input).expect_err("missing seal");
    assert_eq!(error.kind, SubjectReplayErrorKind::NonAdjacentSeal);
}

#[test]
fn receipt_tree_must_equal_manifest_result() {
    let fixture = land_fixture_with_tree(vec![0x21; 48]);
    let bytes = capsule_bytes(
        SubjectKind::Land,
        &fixture.subject,
        &id(&[0x22; 48]),
        Vec::new(),
        vec![fixture.signed_receipt.clone()],
        section2(&fixture.record, &fixture.event),
        fixture.section6.clone(),
    );
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let input = land_input(
        &capsule,
        &profiles,
        &hash,
        &fixture,
        Some(&fixture.seal_event),
    );
    let error = replay_subject(&input).expect_err("wrong receipt tree");
    assert_eq!(error.kind, SubjectReplayErrorKind::ScopeMismatch);
    assert_eq!(error.field, "receipt.tree");
}

#[test]
fn receipt_signature_hash_must_equal_seal_commitment() {
    let fixture = land_fixture_with_tree(vec![0x21; 48]);
    let bytes = land_capsule(&fixture);
    let capsule = decode_capsule(&bytes);
    let profiles = ProfileSet::all();
    let hash = hasher();
    let Body::IssuanceSealed {
        receipt_envelope, ..
    } = &fixture.seal_event.body
    else {
        panic!("fixture seal");
    };
    let mut mutated_envelope = receipt_envelope.clone();
    let sig_hash = fake_hash(HashAlg::Sha384, &[0x90; 32]);
    let at = mutated_envelope
        .windows(sig_hash.len())
        .position(|window| window == sig_hash)
        .expect("signature hash in receipt envelope");
    mutated_envelope[at] ^= 1;
    let mutated_bytes = seal_event_bytes(SEQ + 1, SEQ, &mutated_envelope);
    let mutated_seal = authority_event::decode(&mutated_bytes, &profiles).expect("mutated seal");
    let input = land_input(&capsule, &profiles, &hash, &fixture, Some(&mutated_seal));
    let error = replay_subject(&input).expect_err("wrong receipt signature commitment");
    assert_eq!(error.kind, SubjectReplayErrorKind::ScopeMismatch);
    assert_eq!(error.field, "signatureHash");
}
