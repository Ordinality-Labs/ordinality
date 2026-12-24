//! Shared deterministic fixture for closure-backup integration tests.
//!
//! The hashes and signatures here are non-cryptographic test adapters. They
//! exercise exact comparison and boundary dispatch only; they are not evidence.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{put_id_list, HashAlg, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_hosted::closure_backup::{
    BackupPaths, BoundaryMark, ClosureVerificationInput, CommittedPin, ReceiptSignatureVerifier,
    RedactionFence, VerifiedCommittedFacts,
};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_ops::group_boundary::{Descriptor, StorageRole, Tuple};
use pqvcs_server_ops::land_receipt::{LandReceiptV1, ReceiptPin};
use pqvcs_server_ops::redacted::{CapsuleItem, CapsuleVariant};
use pqvcs_server_proofs::merkle_projection::LeafCut;
use pqvcs_server_proofs::native_role_paths::{HistoricalInclusionNeed, HistoricalPathNeed};
use pqvcs_server_proofs::object_role_closure::MarkerSignatureVerifier;
use pqvcs_server_proofs::object_role_closure::{MarkerProofFacts, ObjectClosurePins};
use pqvcs_server_proofs::proof_preimage::{
    encode_section12_body, encode_section6_body, ClosurePayload, DependencyCensus, NativeHasher,
    PreimageForm, PreimageItem,
};

pub const DOMAIN: [u8; 16] = [1; 16];
pub const JOURNAL_LOG: [u8; 16] = [2; 16];
pub const REPO: [u8; 16] = [3; 16];
pub const TARGET_LOG: [u8; 16] = [4; 16];
pub const REGION: &[u8] = b"eu-west-1";
pub const POLICY_EPOCH: u64 = 3;
pub const GENERATION: u64 = 9;
pub const CLOSURE_SEQ: u64 = 41;
pub const ORIGINAL_JSEQ: u64 = 10;
pub const AUTH_JSEQ: u64 = 20;
pub const LAST_STATUS_JSEQ: u64 = 30;
pub const JOURNAL_CUT: u64 = 64;
pub const STATUS: u64 = 3;
pub const REASON: u64 = 1;
pub const MARKER_SIG_ALG: &[u8] = b"ML-DSA-87";
pub const MARKER_SIG: &[u8] = b"valid-marker-signature";
pub const RECEIPT_SIG: &[u8] = b"valid-receipt-signature";

pub fn u(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

pub fn n(value: usize) -> Vec<u8> {
    u32::try_from(value)
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec()
}

pub fn b(bytes: &[u8]) -> Vec<u8> {
    [n(bytes.len()), bytes.to_vec()].concat()
}

pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
    [n(items.len()), items.concat()].concat()
}

pub fn fixed16(bytes: [u8; 16]) -> Vec<u8> {
    b(&bytes)
}

pub fn fixed48(bytes: [u8; 48]) -> Vec<u8> {
    b(&bytes)
}

/// `wire.rs` native ID: B(algorithm) followed by a fixed-width B(digest).
pub fn wire_id(id: &TypedId) -> Vec<u8> {
    [b(id.alg.name()), b(&id.digest)].concat()
}

/// `rec_codec.rs` typed ID: B(algorithm)||B(digest).
pub fn rec_id(id: &TypedId) -> Vec<u8> {
    [b(id.alg.name()), b(&id.digest)].concat()
}

pub fn wire_sh_strict(key: [u8; 48]) -> Vec<u8> {
    [
        b(b"pqvcs-profile-strict-v1"),
        b(MARKER_SIG_ALG),
        list(&[fixed48(key)]),
    ]
    .concat()
}

pub fn rec_sh_strict(key: [u8; 48]) -> Vec<u8> {
    wire_sh_strict(key)
}

pub fn rec_ctx() -> Vec<u8> {
    [
        fixed16(DOMAIN),
        fixed16(JOURNAL_LOG),
        b(&REPO),
        fixed16(TARGET_LOG),
        u(POLICY_EPOCH),
    ]
    .concat()
}

pub fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; alg.width()];
    for (index, byte) in bytes.iter().enumerate() {
        let slot = index % alg.width();
        out[slot] ^= byte.rotate_left((index % 8) as u32);
    }
    for (index, byte) in out.iter_mut().enumerate() {
        *byte ^= (index as u8).wrapping_mul(19).wrapping_add(7);
    }
    out
}

#[derive(Debug)]
pub struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(fake_hash(alg, bytes))
    }
}

pub static HASHER: TestHasher = TestHasher;

pub fn typed_id(bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: fake_hash(HashAlg::Sha384, bytes),
    }
}

fn capsule_id(id: &TypedId) -> (Vec<u8>, Vec<u8>) {
    (id.alg.name().to_vec(), id.digest.clone())
}

fn encoded_capsule_id(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    [b(&id.0), b(&id.1)].concat()
}

pub fn raw_item(bytes: &[u8]) -> CapsuleItem {
    CapsuleItem {
        original: typed_id(bytes),
        variant: CapsuleVariant::CasBytes(bytes.to_vec()),
    }
}

fn marker_payload(original: &TypedId) -> Vec<u8> {
    [
        b"pqvcs/redacted/v1\0".to_vec(),
        rec_sh_strict([0x4e; 48]),
        rec_ctx(),
        rec_id(original),
        u(ORIGINAL_JSEQ),
        rec_id(&TypedId::sha384_filled(7)),
        rec_id(&TypedId::sha384_filled(8)),
        u(GENERATION),
        u(STATUS),
        u(REASON),
        b(REGION),
    ]
    .concat()
}

pub fn marker_item(original: &TypedId) -> CapsuleItem {
    CapsuleItem {
        original: original.clone(),
        variant: CapsuleVariant::Marker {
            marker: marker_payload(original),
            sig_alg: MARKER_SIG_ALG.to_vec(),
            sig: MARKER_SIG.to_vec(),
            original_jseq: ORIGINAL_JSEQ,
            auth_jseq: AUTH_JSEQ,
            last_status_jseq: LAST_STATUS_JSEQ,
        },
    }
}

pub fn marker_facts(original: &TypedId) -> MarkerProofFacts {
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

fn inclusion(index: u64, leaf: &'static [u8]) -> HistoricalPathNeed<'static> {
    HistoricalPathNeed::Inclusion(HistoricalInclusionNeed {
        log: JOURNAL_LOG,
        head_payload: TypedId::sha384_filled(0x90),
        index,
        size: JOURNAL_CUT,
        leaf,
    })
}

pub fn witnesses() -> Vec<HistoricalPathNeed<'static>> {
    vec![
        inclusion(ORIGINAL_JSEQ, b"original-commitment"),
        inclusion(AUTH_JSEQ, b"human-authorization"),
        inclusion(LAST_STATUS_JSEQ, b"latest-redaction-status"),
    ]
}

pub fn retarget_witnesses(witnesses: &mut [HistoricalPathNeed<'static>], size: u64) {
    for need in witnesses {
        if let HistoricalPathNeed::Inclusion(inclusion) = need {
            inclusion.size = size;
        }
    }
}

pub fn object_pins_at(journal_cut_size: u64) -> ObjectClosurePins<'static> {
    ObjectClosurePins {
        native_hash: HashAlg::Sha384,
        journal_log: JOURNAL_LOG,
        target_log: TARGET_LOG,
        region: REGION,
        regional_markers_enabled: true,
        journal_cut_size,
        journal_checkpoint: TypedId::sha384_filled(0x90),
    }
}

fn land_receipt_payload() -> Vec<u8> {
    [
        b"pqvcs/land-receipt/v1\0".to_vec(),
        wire_sh_strict([0x5e; 48]),
        fixed16(DOMAIN),
        fixed16(REPO),
        fixed16(JOURNAL_LOG),
        fixed16(TARGET_LOG),
        u(8),
        u(6),
        wire_id(&TypedId::sha384_filled(0x20)),
        wire_id(&TypedId::sha384_filled(0x21)),
        wire_id(&TypedId::sha384_filled(0x22)),
        u(9),
        wire_id(&TypedId::sha384_filled(0x23)),
        fixed48([0x30; 48]),
        u(3),
        u(1_000),
        u(500),
        u(1),
        u(1),
    ]
    .concat()
}

pub fn receipt_pin() -> ReceiptPin {
    ReceiptPin {
        domain: DOMAIN,
        repo: REPO,
        journal_log: JOURNAL_LOG,
        repo_log: TARGET_LOG,
    }
}

fn receipt_item() -> PreimageItem {
    let payload = land_receipt_payload();
    PreimageItem {
        seq: GENERATION,
        form: PreimageForm::NonTargetReceipt,
        subject: typed_id(&payload),
        payload,
        envelope: Vec::new(),
        packages: vec![Package {
            role: Role::OriginalSubject,
            signer: Digest48::from_array([0x5e; 48]),
            sig_alg: MARKER_SIG_ALG.to_vec(),
            sig: RECEIPT_SIG.to_vec(),
        }],
        evidence: Vec::new(),
    }
}

fn closure_item(objects: &[TypedId]) -> PreimageItem {
    let closure = ClosurePayload {
        objects: objects.to_vec(),
        decision_tuple: b"decision".to_vec(),
        time_material: Vec::new(),
        policy_payload: b"policy".to_vec(),
    };
    let payload = closure.encode().expect("fixture closure encodes");
    PreimageItem {
        seq: CLOSURE_SEQ,
        form: PreimageForm::PbClosure,
        subject: typed_id(&payload),
        payload,
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    }
}

fn encode_manifest_parts(
    subject_kind: u64,
    subject: &TypedId,
    result: &TypedId,
    seq: u64,
    index: u64,
    objects: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let mut object_wire = Vec::new();
    for id in objects {
        object_wire.extend_from_slice(&wire_id(&TypedId {
            alg: HashAlg::Sha384,
            digest: id.1.clone(),
        }));
    }
    [
        u(subject_kind),
        fixed16(DOMAIN),
        fixed16(REPO),
        wire_id(subject),
        wire_id(result),
        u(seq),
        u(index),
        n(objects.len()),
        object_wire,
        n(0),
    ]
    .concat()
}

fn encode_manifest(objects: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    encode_manifest_parts(
        2,
        &TypedId::sha384_filled(0x51),
        &TypedId::sha384_filled(0x52),
        GENERATION,
        7,
        objects,
    )
}

fn encode_capsule_parts(
    manifest: Vec<u8>,
    section1_body: &[u8],
    section6_body: &[u8],
    section12_body: &[u8],
) -> Vec<u8> {
    let manifest_hash = fake_hash(HashAlg::Sha384, &manifest);
    let mut capsule = [
        b"pqvcs/capsule/v1\0".to_vec(),
        u(2),
        b(&manifest),
        fixed48(<[u8; 48]>::try_from(manifest_hash.as_slice()).unwrap_or([0; 48])),
        n(12),
    ]
    .concat();
    for kind in 1..=12u64 {
        let body = match kind {
            1 => section1_body.to_vec(),
            6 => section6_body.to_vec(),
            12 => section12_body.to_vec(),
            _ => n(0),
        };
        capsule.extend_from_slice(&u(kind));
        capsule.extend_from_slice(&b(&body));
    }
    capsule
}

fn encode_capsule(
    section6_body: &[u8],
    section12_body: &[u8],
    objects: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    encode_capsule_parts(
        encode_manifest(objects),
        &n(0),
        section6_body,
        section12_body,
    )
}

#[derive(Clone)]
pub struct ClosureFixture {
    pub capsule_bytes: Vec<u8>,
    pub census: DependencyCensus,
    pub pin: CommittedPin,
    pub profiles: ProfileSet,
    pub marker_facts: Vec<MarkerProofFacts>,
    pub witnesses: Vec<HistoricalPathNeed<'static>>,
    pub raw_item: CapsuleItem,
    pub marker_item: CapsuleItem,
    pub receipt_item: PreimageItem,
    pub closure_item: PreimageItem,
}

pub fn fixture() -> ClosureFixture {
    let raw = raw_item(b"raw closure object bytes");
    let marker_original = TypedId::sha384_filled(0x42);
    let marker = marker_item(&marker_original);
    let mut items = vec![raw.clone(), marker.clone()];
    items.sort_by_key(|item| rec_id(&item.original));
    let object_ids: Vec<TypedId> = items.iter().map(|item| item.original.clone()).collect();
    let receipt = receipt_item();
    let closure = closure_item(&object_ids);
    let mut preimages = vec![receipt.clone(), closure.clone()];
    preimages.sort_by_key(|item| (item.seq, item.form.code(), rec_id(&item.subject)));
    let section6 = encode_section6_body(&preimages).expect("fixture section6");
    let section12 = encode_section12_body(&items).expect("fixture section12");
    let mut manifest_objects: Vec<_> = object_ids.iter().map(capsule_id).collect();
    manifest_objects.sort_by_key(encoded_capsule_id);
    let capsule_bytes = encode_capsule(&section6, &section12, &manifest_objects);

    let mut census = DependencyCensus::default();
    census.non_target_receipts.insert(receipt.key());
    census.closures.insert(closure.key());

    let pin = CommittedPin {
        role: StorageRole::A,
        native_hash: HashAlg::Sha384,
        descriptor: Descriptor {
            old: Tuple {
                count: 32,
                end: 272,
                root: vec![1; 48],
            },
            new: Tuple {
                count: JOURNAL_CUT,
                end: 528,
                root: vec![2; 48],
            },
            deny_generation: 5,
        },
        mark: BoundaryMark::New,
        generation: GENERATION,
        projection: LeafCut {
            size: GENERATION,
            root: vec![3; 48],
        },
        object_closure: {
            let mut encoded = Vec::new();
            put_id_list(&mut encoded, &object_ids).expect("fixture object list");
            fake_hash(HashAlg::Sha384, &encoded)
        },
        closure: closure.key(),
    };

    ClosureFixture {
        capsule_bytes,
        census,
        pin,
        profiles: ProfileSet::singleton(Profile::Strict),
        marker_facts: vec![marker_facts(&marker_original)],
        witnesses: witnesses(),
        raw_item: raw,
        marker_item: marker,
        receipt_item: receipt,
        closure_item: closure,
    }
}

pub fn land_fixture() -> ClosureFixture {
    let mut fixture = fixture();
    let mut preimages = vec![fixture.receipt_item.clone(), fixture.closure_item.clone()];
    preimages.sort_by_key(|item| (item.seq, item.form.code(), rec_id(&item.subject)));
    let section6 = encode_section6_body(&preimages).expect("land section6");
    let mut items = vec![fixture.raw_item.clone(), fixture.marker_item.clone()];
    items.sort_by_key(|item| rec_id(&item.original));
    let section12 = encode_section12_body(&items).expect("land section12");
    let target_payload = fixture.receipt_item.payload.clone();
    let target_item = [b(&target_payload), b(MARKER_SIG_ALG), b(RECEIPT_SIG)].concat();
    let section1 = list(&[b(&target_item)]);
    let mut manifest_objects: Vec<_> = items
        .iter()
        .map(|item| capsule_id(&item.original))
        .collect();
    manifest_objects.sort_by_key(encoded_capsule_id);
    let manifest = encode_manifest_parts(
        1,
        &TypedId::sha384_filled(0x20),
        &TypedId::sha384_filled(0x21),
        8,
        6,
        &manifest_objects,
    );
    fixture.capsule_bytes = encode_capsule_parts(manifest, &section1, &section6, &section12);
    fixture
}

pub fn verification_input<'a>(
    fixture: &'a ClosureFixture,
    marker_signatures: &'a dyn MarkerSignatureVerifier,
    receipt_signatures: &'a dyn ReceiptSignatureVerifier,
    current_redactions: &'a [RedactionFence],
) -> ClosureVerificationInput<'a> {
    ClosureVerificationInput {
        pin: &fixture.pin,
        census: &fixture.census,
        profiles: &fixture.profiles,
        object_pins: object_pins_at(fixture.pin.selected_tuple().count),
        receipt_pin: receipt_pin(),
        export_permitted: true,
        verified_boundary: VerifiedCommittedFacts {
            tuple: fixture.pin.selected_tuple().clone(),
            projection: fixture.pin.projection.clone(),
            object_closure: fixture.pin.object_closure.clone(),
            generation: fixture.pin.generation,
            closure: fixture.pin.closure.clone(),
        },
        hasher: &HASHER,
        marker_signatures,
        receipt_signatures,
        marker_facts: &fixture.marker_facts,
        historical_paths: &fixture.witnesses,
        current_redactions,
    }
}

pub fn fixture_bundle(fixture: &ClosureFixture) -> TypedId {
    let encoded = pqvcs_server_hosted::closure_backup::encode_backup_bundle(
        &fixture.pin,
        &fixture.capsule_bytes,
    )
    .expect("fixture backup bundle");
    TypedId {
        alg: HashAlg::Sha384,
        digest: fake_hash(HashAlg::Sha384, &encoded),
    }
}

pub fn paths() -> BackupPaths {
    BackupPaths::new(
        StoragePath::parse(b"backup/bundles").expect("bundle dir"),
        StoragePath::parse(b"backup/head.bin").expect("backup head"),
        StoragePath::parse(b"restore/objects").expect("object dir"),
        StoragePath::parse(b"restore/receipts").expect("receipt dir"),
        StoragePath::parse(b"restore/head.bin").expect("restore head"),
    )
    .expect("distinct test paths")
}

#[derive(Debug, Clone)]
pub struct FixtureReceipts {
    pub accept: bool,
    pub payload: Vec<u8>,
}

impl FixtureReceipts {
    pub fn new(accept: bool, payload: Vec<u8>) -> Self {
        Self { accept, payload }
    }

    pub fn accepting(fixture: &ClosureFixture) -> Self {
        Self {
            accept: true,
            payload: fixture.receipt_item.payload.clone(),
        }
    }
}

impl ReceiptSignatureVerifier for FixtureReceipts {
    fn verify_receipt_signature(
        &self,
        _receipt: &LandReceiptV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(
            self.accept
                && algorithm == MARKER_SIG_ALG
                && signature == RECEIPT_SIG
                && payload == self.payload,
        )
    }
}

pub fn receipt_verifier(fixture: &ClosureFixture) -> FixtureReceipts {
    FixtureReceipts::accepting(fixture)
}
