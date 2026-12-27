use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_ops_core::redacted::Redacted;
use pqvcs_server_proofs_core::native_role_paths::HistoricalPathNeed;
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_wire::capsule::Capsule;

// Feature: m4-server-core, Property AT-C03/AT-C18: object role closure matches the manifest ID set and separates exact raw content from authenticated redaction commitments
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_ops_core::redacted::{CapsuleItem, CapsuleVariant};
use pqvcs_server_proofs_core::native_role_paths::HistoricalInclusionNeed;
use pqvcs_server_proofs_core::object_role_closure::{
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
        pqvcs_server_ops_core::redacted::TAG.to_vec(),
        e::sh_strict(),
        ctx,
        enc_id(original),
        e::u(ORIGINAL_JSEQ),
        enc_id(&TypedId::sha384_filled(7)),
        enc_id(&TypedId::sha384_filled(8)),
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
        original_header: TypedId::sha384_filled(7),
        redaction_authorization: TypedId::sha384_filled(8),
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
    let original = TypedId::sha384_filled(0x42);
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
        head_payload: TypedId::sha384_filled(JOURNAL_CHECKPOINT_FILL),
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
        journal_checkpoint: TypedId::sha384_filled(JOURNAL_CHECKPOINT_FILL),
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

#[test]
fn positive_raw_and_marker_roles_close_the_exact_manifest_set() {
    let raw = raw_item(b"raw-object-bytes");
    let fixture = marker_fixture();
    let items = vec![raw.clone(), fixture.item.clone()];
    let raw_items = encode_items(&items);
    let manifest = manifest_for(&items);
    let capsule = capsule_for(manifest, &raw_items);
    let paths = witnesses(&fixture.leaves);

    let verified = verify(&capsule, &fixture.facts, &paths).unwrap();
    assert_eq!(verified.objects.len(), 2);
    assert_eq!(verified.raw_count, 1);
    assert_eq!(verified.redacted_count, 1);
    let raw_verified = verified
        .objects
        .iter()
        .find(|object| object.original == raw.original)
        .unwrap();
    assert_eq!(raw_verified.role, VerifiedObjectRole::RawContent);
    assert_eq!(raw_verified.redaction_status, None);
    let marker_verified = verified
        .objects
        .iter()
        .find(|object| object.original == fixture.item.original)
        .unwrap();
    assert_eq!(marker_verified.role, VerifiedObjectRole::RedactedCommitment);
    assert_eq!(marker_verified.redaction_status, Some(STATUS));
    assert_eq!(marker_verified.tombstone_generation, Some(GENERATION));
}

#[test]
fn manifest_id_set_is_exact_missing_is_incomplete_and_extra_is_unused() {
    let raw = raw_item(b"only-section-object");
    let extra = TypedId::sha384_filled(0x71);
    let items = vec![raw.clone()];
    let raw_items = encode_items(&items);
    let mut manifest = manifest_for(&items);
    manifest.objects.push(capsule_id(&extra));
    manifest
        .objects
        .sort_by_key(|(alg, digest)| [e::b(alg), e::b(digest)].concat());
    let capsule = capsule_for(manifest, &raw_items);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::Incomplete,
        "manifest.object",
    );

    let other = raw_item(b"extra-section-object");
    let items = vec![raw.clone(), other];
    let raw_items = encode_items(&items);
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest, &raw_items);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::UnusedInput,
        "section12.object",
    );
}

#[test]
fn section12_must_be_present() {
    let raw = raw_item(b"raw");
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_without_section(manifest);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::Incomplete,
        "section12",
    );
}

#[test]
fn raw_content_must_hash_exactly_to_the_manifest_object_id() {
    let wrong = CapsuleItem {
        original: TypedId::sha384_filled(9),
        variant: CapsuleVariant::CasBytes(b"not-the-preimage".to_vec()),
    };
    let raw = encode_items(std::slice::from_ref(&wrong));
    let manifest = manifest_for(std::slice::from_ref(&wrong));
    let capsule = capsule_for(manifest, &raw);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::ScopeMismatch,
        "object",
    );
}

#[test]
fn missing_hash_capability_refuses_raw_closure() {
    let raw = raw_item(b"raw");
    let raw_items = encode_items(std::slice::from_ref(&raw));
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest, &raw_items);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let no_hasher = NoHasher;
    let mut input = make_input(&capsule, &profiles, &[], &[]);
    input.hasher = &no_hasher;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::NotEnabled,
        "hash",
    );
}

#[test]
fn native_hash_pin_must_match_the_manifest_algorithm() {
    let raw = raw_item(b"raw");
    let raw_items = encode_items(std::slice::from_ref(&raw));
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest, &raw_items);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let mut input = make_input(&capsule, &profiles, &[], &[]);
    input.pins.native_hash = HashAlg::Sha512;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::ScopeMismatch,
        "nativeHash",
    );
}

#[test]
fn export_refusal_applies_to_both_raw_and_marker_roles() {
    let raw = raw_item(b"raw");
    let raw_items = encode_items(std::slice::from_ref(&raw));
    let manifest = manifest_for(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest, &raw_items);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let mut input = make_input(&capsule, &profiles, &[], &[]);
    input.export_permitted = false;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::ScopeMismatch,
        "export",
    );
}

#[test]
fn regional_marker_capability_and_region_pin_are_enforced() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let mut input = make_input(&capsule, &profiles, &fixture.facts, &paths);
    input.pins.regional_markers_enabled = false;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::NotEnabled,
        "regionalMarker",
    );

    let original = TypedId::sha384_filled(0x42);
    let wrong_region_payload = marker_payload_with(
        &original,
        e::ctx(POLICY_EPOCH),
        GENERATION,
        STATUS,
        REASON,
        b"us-east-1",
    );
    let item = marker_item_with(
        &original,
        wrong_region_payload,
        SIG_ALG,
        VALID_SIG,
        ORIGINAL_JSEQ,
        AUTH_JSEQ,
        LAST_STATUS_JSEQ,
    );
    expect_error(
        marker_verify_result(item),
        ObjectClosureErrorKind::ScopeMismatch,
        "region",
    );
}

#[test]
fn marker_scope_is_bound_to_manifest_journal_and_target() {
    let original = TypedId::sha384_filled(0x42);
    let cases = [
        ([9; 16], JOURNAL_LOG, REPO, TARGET_LOG, "marker.domain"),
        (DOMAIN, [9; 16], REPO, TARGET_LOG, "marker.journal"),
        (DOMAIN, JOURNAL_LOG, [9; 16], TARGET_LOG, "marker.repo"),
        (DOMAIN, JOURNAL_LOG, REPO, [9; 16], "marker.targetLog"),
    ];
    for (domain, journal, repo, target, field) in cases {
        let ctx = ctx_bytes(domain, journal, repo, target, POLICY_EPOCH);
        let payload = marker_payload_with(&original, ctx, GENERATION, STATUS, REASON, REGION);
        let item = marker_item_with(
            &original,
            payload,
            SIG_ALG,
            VALID_SIG,
            ORIGINAL_JSEQ,
            AUTH_JSEQ,
            LAST_STATUS_JSEQ,
        );
        expect_error(
            marker_verify_result(item),
            ObjectClosureErrorKind::ScopeMismatch,
            field,
        );
    }
}

#[test]
fn inactive_marker_profile_is_not_enabled() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    let profiles = ProfileSet::singleton(Profile::Default);
    expect_error(
        verify_with_profile(&capsule, &profiles, &fixture.facts, &paths),
        ObjectClosureErrorKind::NotEnabled,
        "marker.profile",
    );
}

#[test]
fn signature_algorithm_detached_algorithm_and_signature_are_authenticated() {
    let original = TypedId::sha384_filled(0x42);
    let wrong_outer_alg = marker_item_with(
        &original,
        marker_payload(&original),
        b"unsupported-outer-alg",
        VALID_SIG,
        ORIGINAL_JSEQ,
        AUTH_JSEQ,
        LAST_STATUS_JSEQ,
    );
    expect_error(
        marker_verify_result(wrong_outer_alg),
        ObjectClosureErrorKind::ScopeMismatch,
        "sigAlg",
    );

    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    let profiles = ProfileSet::singleton(Profile::Strict);

    let reject = RejectSignatures;
    let mut input = make_input(&capsule, &profiles, &fixture.facts, &paths);
    input.marker_signatures = &reject;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::ScopeMismatch,
        "sig",
    );

    let unsupported = UnsupportedSignatures;
    let mut input = make_input(&capsule, &profiles, &fixture.facts, &paths);
    input.marker_signatures = &unsupported;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::NotEnabled,
        "sigAlg",
    );
}

#[test]
fn missing_duplicate_and_extra_marker_facts_are_refused() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let paths = witnesses(&fixture.leaves);
    expect_error(
        verify(&capsule, &[], &paths),
        ObjectClosureErrorKind::Incomplete,
        "markerFacts",
    );

    let duplicate = vec![fixture.facts[0].clone(), fixture.facts[0].clone()];
    expect_error(
        verify(&capsule, &duplicate, &paths),
        ObjectClosureErrorKind::InvalidValue,
        "markerFacts.duplicate",
    );

    let mut extra = fixture.facts.clone();
    extra.push(facts_for(&TypedId::sha384_filled(0x99)));
    expect_error(
        verify(&capsule, &extra, &paths),
        ObjectClosureErrorKind::UnusedInput,
        "markerFacts",
    );
}

#[test]
fn marker_facts_must_match_the_exact_marker_and_sequence_links() {
    let error = expect_fact_failure(
        |fact| fact.policy_epoch = POLICY_EPOCH + 1,
        "markerFacts.policyEpoch",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
    let error = expect_fact_failure(
        |fact| fact.tombstone_generation = GENERATION + 1,
        "markerFacts.tombstoneGeneration",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
    let error = expect_fact_failure(
        |fact| fact.original_header = TypedId::sha384_filled(0x77),
        "markerFacts.originalHeader",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
    let error = expect_fact_failure(
        |fact| fact.signer_key_ids = vec![[0x77; 48]],
        "markerFacts.signerKeyIds",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
    let error = expect_fact_failure(
        |fact| fact.last_status_jseq = LAST_STATUS_JSEQ + 1,
        "markerFacts.lastStatusJseq",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
}

#[test]
fn marker_certificate_authorization_policy_hold_purge_and_acl_facts_are_required() {
    for (field, mutate) in [
        (
            "signerCertificate",
            (|fact: &mut MarkerProofFacts| fact.signer_certificate_valid = false)
                as fn(&mut MarkerProofFacts),
        ),
        ("markerUsage", |fact| fact.marker_usage_enrolled = false),
        ("originalCommitment", |fact| {
            fact.original_commitment_witnessed = false
        }),
        ("distinctHumanAuthorization", |fact| {
            fact.distinct_human_authorization = false
        }),
        ("policy", |fact| fact.policy_permits_redaction = false),
        ("legalhold", |fact| fact.legalhold_permits_status = false),
        ("purgeReplay", |fact| fact.purge_events_replayed = false),
        ("purposeAcl", |fact| fact.purpose_acl_permitted = false),
    ] {
        let error = expect_fact_failure(mutate, field);
        assert_eq!(error.kind, ObjectClosureErrorKind::ScopeMismatch);
        assert_eq!(error.field, field);
    }
}

#[test]
fn marker_witnesses_must_cover_original_authorization_and_latest_status() {
    for removed in [0usize, 1, 2] {
        let fixture = marker_fixture();
        let raw = encode_items(std::slice::from_ref(&fixture.item));
        let manifest = manifest_for(std::slice::from_ref(&fixture.item));
        let capsule = capsule_for(manifest, &raw);
        let mut paths = witnesses(&fixture.leaves);
        paths.remove(removed);
        expect_error(
            verify(&capsule, &fixture.facts, &paths),
            ObjectClosureErrorKind::Incomplete,
            "witness",
        );
    }
}

#[test]
fn witness_paths_must_be_inclusions_inside_the_covering_journal_cut() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let mut paths = witnesses(&fixture.leaves);
    if let HistoricalPathNeed::Inclusion(inclusion) = &mut paths[0] {
        inclusion.size = JOURNAL_CUT + 1;
    }
    expect_error(
        verify(&capsule, &fixture.facts, &paths),
        ObjectClosureErrorKind::Incomplete,
        "witness",
    );

    let mut paths = witnesses(&fixture.leaves);
    if let HistoricalPathNeed::Inclusion(inclusion) = &mut paths[0] {
        inclusion.log = TARGET_LOG;
    }
    expect_error(
        verify(&capsule, &fixture.facts, &paths),
        ObjectClosureErrorKind::Incomplete,
        "witness",
    );

    let profiles = ProfileSet::singleton(Profile::Strict);
    let paths = witnesses(&fixture.leaves);
    let mut input = make_input(&capsule, &profiles, &fixture.facts, &paths);
    input.pins.journal_cut_size = LAST_STATUS_JSEQ;
    expect_error(
        verify_object_role_closure(&input),
        ObjectClosureErrorKind::Incomplete,
        "journalCut",
    );
}

#[test]
fn marker_witness_under_another_signed_checkpoint_does_not_cover_the_cut() {
    let fixture = marker_fixture();
    let raw = encode_items(std::slice::from_ref(&fixture.item));
    let manifest = manifest_for(std::slice::from_ref(&fixture.item));
    let capsule = capsule_for(manifest, &raw);
    let mut paths = witnesses(&fixture.leaves);
    if let HistoricalPathNeed::Inclusion(inclusion) = &mut paths[0] {
        inclusion.head_payload = TypedId::sha384_filled(0x91);
    }
    expect_error(
        verify(&capsule, &fixture.facts, &paths),
        ObjectClosureErrorKind::Incomplete,
        "witness",
    );
}

#[test]
fn debug_summary_does_not_render_capsule_bytes_or_historical_leaves() {
    let raw = raw_item(b"secret raw object payload");
    let encoded = encode_items(std::slice::from_ref(&raw));
    let capsule = capsule_for(manifest_for(std::slice::from_ref(&raw)), &encoded);
    let paths = [inclusion(0, b"secret historical journal leaf")];
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = make_input(&capsule, &profiles, &[], &paths);

    let debug = format!("{input:?}");
    assert!(!debug.contains("secret raw object payload"));
    assert!(!debug.contains("secret historical journal leaf"));
}

#[test]
fn section12_items_must_be_in_canonical_object_id_order() {
    let low = CapsuleItem {
        original: TypedId::sha384_filled(0x10),
        variant: CapsuleVariant::CasBytes(b"low".to_vec()),
    };
    let high = CapsuleItem {
        original: TypedId::sha384_filled(0x20),
        variant: CapsuleVariant::CasBytes(b"high".to_vec()),
    };
    let reversed = vec![high.encode().unwrap(), low.encode().unwrap()];
    let manifest = manifest_for(&[low, high]);
    let capsule = capsule_for(manifest, &reversed);
    expect_error(
        verify(&capsule, &[], &[]),
        ObjectClosureErrorKind::InvalidValue,
        "section12",
    );
}

#[test]
fn malformed_marker_fact_id_width_is_refused() {
    let error = expect_fact_failure(
        |fact| fact.original.digest.truncate(47),
        "markerFacts.original",
    );
    assert_eq!(error.kind, ObjectClosureErrorKind::Malformed);
}

#[test]
fn malformed_section12_item_is_a_codec_refusal() {
    let raw = vec![vec![0x01, 0x02, 0x03]];
    let any_item = raw_item(b"raw");
    let manifest = manifest_for(std::slice::from_ref(&any_item));
    let capsule = capsule_for(manifest, &raw);
    let error = verify(&capsule, &[], &[]).unwrap_err();
    assert!(matches!(
        error.kind,
        ObjectClosureErrorKind::Truncated
            | ObjectClosureErrorKind::Malformed
            | ObjectClosureErrorKind::InvalidValue
            | ObjectClosureErrorKind::UnknownRecord
    ));
    assert_eq!(error.field, "section12");
}
