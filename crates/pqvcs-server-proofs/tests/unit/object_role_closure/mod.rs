use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_ops::redacted::{CapsuleVariant, Redacted};
use pqvcs_server_proofs::native_role_paths::HistoricalPathNeed;
use pqvcs_server_proofs::proof_preimage::NativeHasher;
use pqvcs_wire::capsule::Capsule;

// Feature: m4-server-core, Property AT-C03/AT-C18: object role closure matches the manifest ID set and separates exact raw content from authenticated redaction commitments
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_ops::redacted::CapsuleItem;
use pqvcs_server_proofs::native_role_paths::HistoricalInclusionNeed;
use pqvcs_server_proofs::object_role_closure::{
    verify_object_role_closure, MarkerProofFacts, MarkerSignatureVerifier, ObjectClosureError,
    ObjectClosureErrorKind, ObjectClosureInput, ObjectClosurePins, VerifiedObjectClosure,
    VerifiedObjectRole, OBJECT_SECTION,
};
use pqvcs_wire::capsule::{Manifest, Section, SubjectKind};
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
const JOURNAL_CHECKPOINT_FILL: u8 = 0x90;
const GENERATION: u64 = 7;
const STATUS: u64 = 3;
const REASON: u64 = 1;
const SIG_ALG: &[u8] = b"ML-DSA-87";
const VALID_SIG: &[u8] = b"valid-marker-signature";

fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; alg.width()];
    for (i, byte) in bytes.iter().enumerate() {
        let slot = i % alg.width();
        out[slot] ^= byte.rotate_left((i % 8) as u32);
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte ^= (i as u8).wrapping_mul(19).wrapping_add(7);
    }
    out
}

#[derive(Debug)]
struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(fake_hash(alg, bytes))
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

#[derive(Debug)]
struct UnsupportedSignatures;

impl MarkerSignatureVerifier for UnsupportedSignatures {
    fn verify_marker_signature(
        &self,
        _marker: &Redacted,
        _payload: &[u8],
        _algorithm: &[u8],
        _signature: &[u8],
    ) -> Option<bool> {
        None
    }
}

static HASHER: TestHasher = TestHasher;
static ACCEPT: AcceptSignatures = AcceptSignatures;

fn typed_id(bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: fake_hash(HashAlg::Sha384, bytes),
    }
}

fn fill_id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn capsule_id(id: &TypedId) -> pqvcs_wire::capsule::Id {
    (id.alg.name().to_vec(), id.digest.clone())
}

fn enc_id(id: &TypedId) -> Vec<u8> {
    [e::b(id.alg.name()), e::b(&id.digest)].concat()
}

fn encoded_id_key(id: &TypedId) -> Vec<u8> {
    enc_id(id)
}

fn sorted_items(items: &[CapsuleItem]) -> Vec<CapsuleItem> {
    let mut out = items.to_vec();
    out.sort_by_key(|item| encoded_id_key(&item.original));
    out
}

fn encode_items(items: &[CapsuleItem]) -> Vec<Vec<u8>> {
    sorted_items(items)
        .iter()
        .map(|item| item.encode().unwrap())
        .collect()
}

fn manifest_for(items: &[CapsuleItem]) -> Manifest {
    let mut ids: Vec<TypedId> = sorted_items(items)
        .iter()
        .map(|item| item.original.clone())
        .collect();
    ids.sort_by_key(encoded_id_key);
    Manifest {
        subject_kind: SubjectKind::Land,
        domain: DOMAIN,
        repo: REPO,
        subject: (b"sha384".to_vec(), vec![0x51; 48]),
        result: (b"sha384".to_vec(), vec![0x52; 48]),
        seq: 42,
        index: 7,
        objects: ids.iter().map(capsule_id).collect(),
        statements: Vec::new(),
    }
}

fn capsule_for<'a>(manifest: Manifest, raw_items: &'a [Vec<u8>]) -> Capsule<'a> {
    Capsule {
        manifest_bytes: b"manifest",
        manifest,
        manifest_hash: [0; 48],
        manifest_hash_at: 0,
        sections: vec![Section {
            kind: OBJECT_SECTION,
            items: raw_items.iter().map(Vec::as_slice).collect(),
        }],
    }
}

fn capsule_without_section(manifest: Manifest) -> Capsule<'static> {
    Capsule {
        manifest_bytes: b"manifest",
        manifest,
        manifest_hash: [0; 48],
        manifest_hash_at: 0,
        sections: Vec::new(),
    }
}

fn ctx_bytes(
    domain: [u8; 16],
    journal: [u8; 16],
    repo: [u8; 16],
    target: [u8; 16],
    epoch: u64,
) -> Vec<u8> {
    [
        e::b(&domain),
        e::b(&journal),
        e::b(&repo),
        e::b(&target),
        e::u(epoch),
    ]
    .concat()
}

fn marker_payload_with(
    original: &TypedId,
    ctx: Vec<u8>,
    generation: u64,
    status: u64,
    reason: u64,
    region: &[u8],
) -> Vec<u8> {
    [
        pqvcs_server_ops::redacted::TAG.to_vec(),
        e::sh_strict(),
        ctx,
        enc_id(original),
        e::u(ORIGINAL_JSEQ),
        enc_id(&fill_id(7)),
        enc_id(&fill_id(8)),
        e::u(generation),
        e::u(status),
        e::u(reason),
        e::b(region),
    ]
    .concat()
}

fn marker_payload(original: &TypedId) -> Vec<u8> {
    marker_payload_with(
        original,
        e::ctx(POLICY_EPOCH),
        GENERATION,
        STATUS,
        REASON,
        REGION,
    )
}

fn marker_item_with(
    original: &TypedId,
    payload: Vec<u8>,
    sig_alg: &[u8],
    sig: &[u8],
    original_jseq: u64,
    auth_jseq: u64,
    last_status_jseq: u64,
) -> CapsuleItem {
    CapsuleItem {
        original: original.clone(),
        variant: CapsuleVariant::Marker {
            marker: payload,
            sig_alg: sig_alg.to_vec(),
            sig: sig.to_vec(),
            original_jseq,
            auth_jseq,
            last_status_jseq,
        },
    }
}

fn marker_item(original: &TypedId) -> CapsuleItem {
    marker_item_with(
        original,
        marker_payload(original),
        SIG_ALG,
        VALID_SIG,
        ORIGINAL_JSEQ,
        AUTH_JSEQ,
        LAST_STATUS_JSEQ,
    )
}

fn raw_item(bytes: &[u8]) -> CapsuleItem {
    CapsuleItem {
        original: typed_id(bytes),
        variant: CapsuleVariant::CasBytes(bytes.to_vec()),
    }
}

fn facts_for(original: &TypedId) -> MarkerProofFacts {
    MarkerProofFacts {
        original: original.clone(),
        original_jseq: ORIGINAL_JSEQ,
        original_header: fill_id(7),
        redaction_authorization: fill_id(8),
        tombstone_generation: GENERATION,
        status: STATUS,
        reason_code: REASON,
        policy_epoch: POLICY_EPOCH,
        signer_key_ids: vec![[0x4e; 48]],
        auth_jseq: AUTH_JSEQ,
        last_status_jseq: LAST_STATUS_JSEQ,
        signer_certificate_valid: true,
        marker_usage_enrolled: true,
        original_commitment_witnessed: true,
        distinct_human_authorization: true,
        policy_permits_redaction: true,
        legalhold_permits_status: true,
        purge_events_replayed: true,
        purpose_acl_permitted: true,
    }
}

struct MarkerFixture {
    item: CapsuleItem,
    facts: Vec<MarkerProofFacts>,
    leaves: Vec<Vec<u8>>,
}

fn marker_fixture() -> MarkerFixture {
    let original = fill_id(0x42);
    MarkerFixture {
        item: marker_item(&original),
        facts: vec![facts_for(&original)],
        leaves: vec![
            b"original-commitment".to_vec(),
            b"human-authorization".to_vec(),
            b"latest-redaction-status".to_vec(),
        ],
    }
}

fn inclusion(index: u64, leaf: &[u8]) -> HistoricalPathNeed<'_> {
    HistoricalPathNeed::Inclusion(HistoricalInclusionNeed {
        log: JOURNAL_LOG,
        head_payload: fill_id(JOURNAL_CHECKPOINT_FILL),
        index,
        size: JOURNAL_CUT,
        leaf,
    })
}

fn witnesses(leaves: &[Vec<u8>]) -> Vec<HistoricalPathNeed<'_>> {
    vec![
        inclusion(ORIGINAL_JSEQ, &leaves[0]),
        inclusion(AUTH_JSEQ, &leaves[1]),
        inclusion(LAST_STATUS_JSEQ, &leaves[2]),
    ]
}

fn pins() -> ObjectClosurePins<'static> {
    ObjectClosurePins {
        native_hash: HashAlg::Sha384,
        journal_log: JOURNAL_LOG,
        target_log: TARGET_LOG,
        region: REGION,
        regional_markers_enabled: true,
        journal_cut_size: JOURNAL_CUT,
        journal_checkpoint: fill_id(JOURNAL_CHECKPOINT_FILL),
    }
}

fn make_input<'a>(
    capsule: &'a Capsule<'a>,
    profiles: &'a ProfileSet,
    facts: &'a [MarkerProofFacts],
    paths: &'a [HistoricalPathNeed<'a>],
) -> ObjectClosureInput<'a> {
    ObjectClosureInput {
        capsule,
        profiles,
        pins: pins(),
        export_permitted: true,
        hasher: &HASHER,
        marker_signatures: &ACCEPT,
        marker_facts: facts,
        historical_paths: paths,
    }
}

fn verify_with_profile<'a>(
    capsule: &'a Capsule<'a>,
    profiles: &'a ProfileSet,
    facts: &'a [MarkerProofFacts],
    paths: &'a [HistoricalPathNeed<'a>],
) -> Result<VerifiedObjectClosure, ObjectClosureError> {
    let input = make_input(capsule, profiles, facts, paths);
    verify_object_role_closure(&input)
}

fn verify<'a>(
    capsule: &'a Capsule<'a>,
    facts: &'a [MarkerProofFacts],
    paths: &'a [HistoricalPathNeed<'a>],
) -> Result<VerifiedObjectClosure, ObjectClosureError> {
    let profiles = ProfileSet::singleton(Profile::Strict);
    verify_with_profile(capsule, &profiles, facts, paths)
}

fn expect_error(
    result: Result<VerifiedObjectClosure, ObjectClosureError>,
    kind: ObjectClosureErrorKind,
    field: &'static str,
) {
    let error = result.unwrap_err();
    assert_eq!(error.kind, kind, "unexpected error: {error}");
    assert_eq!(error.field, field, "unexpected error: {error}");
}

fn marker_verify_result(item: CapsuleItem) -> Result<VerifiedObjectClosure, ObjectClosureError> {
    let facts = vec![facts_for(&item.original)];
    let raw = encode_items(std::slice::from_ref(&item));
    let manifest = manifest_for(std::slice::from_ref(&item));
    let capsule = capsule_for(manifest, &raw);
    let fixture = marker_fixture();
    let paths = witnesses(&fixture.leaves);
    verify(&capsule, &facts, &paths)
}

fn expect_fact_failure(
    mutate: impl Fn(&mut MarkerProofFacts),
    field: &'static str,
) -> ObjectClosureError {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    let mut facts = fixture.facts.clone();
    mutate(&mut facts[0]);
    let error = verify(&capsule, &facts, &paths).unwrap_err();
    assert_eq!(error.field, field, "unexpected error: {error}");
    error
}

mod part1;
