//! Regression and integration tests verifying that pinned incremental proofs
//! always use sparse leaf loading under the default `MAX_PUBLICATION_LEAVES`
//! budget, regardless of whether `head.tree_size <= max_leaves`.

use aws_lc_rs::digest;
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{
    PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind, CheckpointPin, CheckpointV2};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_proofs::native_role_paths::NativeHeadSignatureVerifier;
use pqvcs_server_proofs::note_time::{parse_publication_note, NoteSignatureVerifier};
use pqvcs_server_proofs::proof_serving::{
    CheckpointSignature, CheckpointSignatureSource, PriorPublicationNotePin,
    ProofServingEntitlement, ProofServingError, ProofServingServer, PublicationProofRequest,
    PublicationProofResponse,
};
use pqvcs_server_proofs::publication_pair::{PublicationHead, PublicationPaths, PublicationPins};
use pqvcs_server_proofs::publication_roles::PublicationProofBody;
use pqvcs_server_proofs::witness_quorum::WitnessQuorumPins;
use pqvcs_server_sim::SimFs;
use pqvcs_server_sim_test_support as common;
use pqvcs_wire::signer_roster::{Operator, Roster};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use common::encoding::{base64_encode, sha384_array};
use common::publication::{operator_key, quorum_paths, witness_payload_with_key, StrictSignatures};
use common::{b, RingNativeHasher as Hasher};

const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const DEFAULT_PROFILE: &[u8] = b"pqvcs-profile-default-v1";
const COMPOSITE_ALG: &[u8] = b"id-MLDSA87-ECDSA-P384-SHA512";
const ALG_STRICT: &[u8] = b"ML-DSA-87";
const SIGNATURE: &[u8] = b"ok:composite-signature";
const PUBLISHER: &[u8] = b"pub+zzzz";
const OP1: &[u8] = b"n1+aaaa";
const OP2: &[u8] = b"n2+bbbb";
const OP3: &[u8] = b"n3+cccc";
const STRICT_BUNDLE_TAG: &[u8] = b"pqvcs/witness-quorum/strict/v1\0";

fn u64be(x: u64) -> Vec<u8> {
    x.to_be_bytes().to_vec()
}
fn id(fill: u8) -> Vec<u8> {
    [b(b"sha384"), b(&[fill; 48])].concat()
}
fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}
fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}
fn leaf_hash(payload: &[u8]) -> Vec<u8> {
    sha256(&[[0u8].as_slice(), payload].concat())
}
fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    sha256(&[[1u8].as_slice(), left, right].concat())
}
fn mth(leaves: &[Vec<u8>]) -> Vec<u8> {
    match leaves.len() {
        0 => sha256(&[]),
        1 => leaves.first().cloned().expect("one leaf"),
        n => {
            let mut k = 1usize;
            while k.saturating_mul(2) < n {
                k = k.saturating_mul(2);
            }
            node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

#[derive(Debug)]
struct Notes;
impl NoteSignatureVerifier for Notes {
    fn verify_note_signers(&self, _note_text: &[u8], _signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        Some(vec![PUBLISHER.to_vec(), OP1.to_vec(), OP2.to_vec()])
    }
}

#[derive(Debug)]
struct SignatureSource;
impl CheckpointSignatureSource for SignatureSource {
    fn checkpoint_signature(
        &self,
        _checkpoint: &CheckpointV2,
        _payload: &[u8],
    ) -> Option<CheckpointSignature> {
        Some(CheckpointSignature {
            algorithm: COMPOSITE_ALG.to_vec(),
            signature: SIGNATURE.to_vec(),
        })
    }
}

#[derive(Debug)]
struct StrictKeys;
impl KeyIdDerivation for StrictKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        (algorithm == ALG_STRICT).then(|| sha384_array(&[b(algorithm), b(public)].concat()))
    }
}

#[derive(Debug, Default)]
struct CountingSignatureVerifier {
    calls: AtomicU64,
}
impl CountingSignatureVerifier {
    fn count(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }
}
impl NativeHeadSignatureVerifier for CountingSignatureVerifier {
    fn verify_checkpoint_signature(
        &self,
        _checkpoint: &CheckpointV2,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        (algorithm == COMPOSITE_ALG).then_some(signature == SIGNATURE)
    }
}

struct ReadTrackingFs {
    inner: SimFs,
    reads_by_path: BTreeMap<Vec<u8>, u64>,
    total_reads: u64,
}
impl ReadTrackingFs {
    fn new(inner: SimFs) -> Self {
        Self {
            inner,
            reads_by_path: BTreeMap::new(),
            total_reads: 0,
        }
    }
    fn reads_for(&self, path: &StoragePath) -> u64 {
        self.reads_by_path
            .get(&path.as_bytes())
            .copied()
            .unwrap_or(0)
    }
}
impl StorageFs for ReadTrackingFs {
    fn max_read_bytes(&self) -> usize {
        self.inner.max_read_bytes()
    }
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.total_reads = self.total_reads.saturating_add(1);
        let entry = self
            .reads_by_path
            .entry(path.as_bytes().to_vec())
            .or_insert(0);
        *entry = entry.saturating_add(1);
        self.inner.read_at(path, offset, buf)
    }
    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }
    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.inner.publish(path, bytes, mode)
    }
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

fn operator(id: u8, note_key: &[u8]) -> Operator {
    let public = [vec![id; 2_592], vec![id; 97]].concat();
    Operator {
        id: [id; 16],
        note_keys: vec![note_key.to_vec()],
        strict_pk: None,
        monitor_pk: [b(COMPOSITE_ALG), b(&public)].concat(),
    }
}
fn publication_pins() -> PublicationPins {
    PublicationPins {
        identity: CheckpointPin {
            domain: DOMAIN,
            log: IDENTITY_LOG,
            kind: CheckpointKind::Identity,
        },
        dependent: CheckpointPin {
            domain: DOMAIN,
            log: JOURNAL_LOG,
            kind: CheckpointKind::AuthorityJournal,
        },
        origin: ORIGIN.to_vec(),
        native: NativeHash::Sha384,
        profiles: ProfileSet::singleton(Profile::Default),
    }
}
fn quorum_pins() -> WitnessQuorumPins {
    let roster = Roster {
        log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 0,
        q: 2,
        operators: vec![operator(1, OP1), operator(2, OP2), operator(3, OP3)],
    };
    common::publication::quorum_pins(publication_pins(), roster, PUBLISHER)
}
fn strict_pins() -> WitnessQuorumPins {
    let mut pins = quorum_pins();
    pins.publication.profiles = ProfileSet::all();
    for op in &mut pins.roster.operators {
        let public = vec![op.id[0].saturating_add(20); 2_592];
        op.strict_pk = Some([b(ALG_STRICT), b(&public)].concat());
    }
    pins
}
fn publication_paths() -> PublicationPaths {
    PublicationPaths::new(
        path("pub/pair-state.bin"),
        path("pub/head.bin"),
        path("pub/leaves"),
    )
    .expect("distinct publication paths")
}

fn checkpoint(
    log: [u8; 16],
    kind: u64,
    serial: u64,
    position: u64,
    anchor_hash: &[u8],
    time_ms: u64,
) -> Vec<u8> {
    let sh = [
        b(DEFAULT_PROFILE),
        b(COMPOSITE_ALG),
        (2u32).to_be_bytes().to_vec(),
        b(&[0xf5; 48]),
        b(&[0xae; 48]),
    ]
    .concat();
    [
        b"pqvcs/checkpoint/v2\0".to_vec(),
        sh,
        b(&DOMAIN),
        b(&log),
        u64be(kind),
        b(DEFAULT_PROFILE),
        b(b"sha384"),
        b(&[0x20; 48]),
        u64be(0),
        u64be(if kind == 2 { 7 } else { 40 }),
        id(if kind == 2 { 0x32 } else { 0x31 }),
        u64be(40),
        id(0x31),
        u64be(7),
        id(0x32),
        u64be(serial),
        u64be(position),
        b(ORIGIN),
        u64be(if kind == 2 {
            0
        } else {
            position.saturating_sub(1)
        }),
        b(if kind == 2 { b"" } else { anchor_hash }),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}

fn payloads_for_pairs(pairs: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for pair in 0..pairs {
        let position = pair.saturating_mul(2);
        let time = pair.saturating_add(1).saturating_mul(1_000);
        let serial = pair.saturating_add(1);
        let anchor = checkpoint(IDENTITY_LOG, 2, serial, position, b"", time);
        let dependent = checkpoint(
            JOURNAL_LOG,
            3,
            serial,
            position.saturating_add(1),
            &sha384(&anchor),
            time,
        );
        out.push(anchor);
        out.push(dependent);
    }
    out
}

fn signed_note(origin: &[u8], size: u64, root: &[u8]) -> Vec<u8> {
    [
        origin,
        b"\n",
        size.to_string().as_bytes(),
        b"\n",
        &base64_encode(root),
        b"\n\n\xE2\x80\x94 pub MTIzNA==\n\xE2\x80\x94 op1 MTIzNA==\n\xE2\x80\x94 op2 MTIzNA==\n",
    ]
    .concat()
}

fn note_digest(note: &[u8]) -> [u8; 32] {
    parse_publication_note(note, 0)
        .expect("note parses")
        .digest32
}

fn verify_inclusion(leaf: &[u8], index: u64, size: u64, proof: &[Vec<u8>], root: &[u8]) -> bool {
    let mut f = index;
    let mut s = size.saturating_sub(1);
    let mut r = leaf.to_vec();
    for p in proof {
        if s == 0 {
            return false;
        }
        if f % 2 == 1 || f == s {
            r = node_hash(p, &r);
            while f.is_multiple_of(2) && f != 0 {
                f /= 2;
                s /= 2;
            }
        } else {
            r = node_hash(&r, p);
        }
        f /= 2;
        s /= 2;
    }
    s == 0 && r == root
}

fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &[u8],
    new_root: &[u8],
    proof: &[Vec<u8>],
) -> bool {
    if old_size == 0 || old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    let mut path: Vec<&[u8]> = Vec::new();
    if old_size.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof.iter().map(Vec::as_slice));
    let mut f = old_size.saturating_sub(1);
    let mut s = new_size.saturating_sub(1);
    while f % 2 == 1 {
        f /= 2;
        s /= 2;
    }
    let Some((seed, rest)) = path.split_first() else {
        return false;
    };
    let mut fr = seed.to_vec();
    let mut sr = fr.clone();
    for c in rest {
        if s == 0 {
            return false;
        }
        if f % 2 == 1 || f == s {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while f.is_multiple_of(2) && f != 0 {
                f /= 2;
                s /= 2;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        f /= 2;
        s /= 2;
    }
    s == 0 && fr == old_root && sr == new_root
}

fn write_strict_bundle(fs: &mut SimFs, payloads: &[Vec<u8>], note: &[u8]) {
    let parsed = parse_publication_note(note, 0).expect("note parses");
    let note_digest = sha384(&parsed.note_text);
    let pins = publication_pins();
    let first = usize::try_from(parsed.tree_size)
        .expect("size")
        .saturating_sub(2);
    let mut items = Vec::new();
    for (payload, pin) in [
        (&payloads[first], &pins.identity),
        (&payloads[first.saturating_add(1)], &pins.dependent),
    ] {
        let cp = checkpoint_v2::decode(payload, &pins.profiles, pin).expect("checkpoint decodes");
        let payload_id = sha384(payload);
        for op in [1u8, 2u8] {
            let statement = witness_payload_with_key(
                &cp,
                &payload_id,
                op,
                operator_key(op.saturating_add(20)),
                &note_digest,
            );
            items.push([b(&statement), b(ALG_STRICT), b(b"ok")].concat());
        }
    }
    let mut bytes = STRICT_BUNDLE_TAG.to_vec();
    bytes.extend_from_slice(&u64be(1));
    bytes.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for item in &items {
        bytes.extend_from_slice(&b(item));
    }
    let path = quorum_paths()
        .strict_path(parsed.tree_size)
        .expect("strict path");
    fs.create_exclusive(&path, &bytes)
        .expect("write strict bundle");
}

struct MultiPairFixture {
    fs: SimFs,
    payloads: Vec<Vec<u8>>,
    leaf_hashes: Vec<Vec<u8>>,
    prior_size: u64,
    head_size: u64,
    prior_root: Vec<u8>,
    head_root: Vec<u8>,
    prior_note: Vec<u8>,
    head_note: Vec<u8>,
}

fn multi_pair_fixture(
    pairs: u64,
    prior_pairs: u64,
    write_historical_leaves: bool,
    write_subtrees: bool,
) -> MultiPairFixture {
    assert!(pairs >= 2 && prior_pairs >= 2 && prior_pairs <= pairs);
    let head_size = pairs.saturating_mul(2);
    let prior_size = prior_pairs.saturating_mul(2);
    let boundary_start = prior_size.saturating_sub(2);
    let payloads = payloads_for_pairs(pairs);
    let leaf_hashes: Vec<Vec<u8>> = payloads.iter().map(|p| leaf_hash(p)).collect();
    let mut fs = SimFs::new();
    let paths = publication_paths();
    let first_written = if write_historical_leaves {
        0
    } else {
        boundary_start
    };
    for position in first_written..head_size {
        fs.create_exclusive(
            &paths.leaf_path(position).expect("leaf path"),
            &payloads[position as usize],
        )
        .expect("write leaf");
    }
    if write_subtrees {
        let n = leaf_hashes.len();
        let mut width = 2usize;
        while width <= n {
            let mut start = 0usize;
            while start.saturating_add(width) <= n {
                let digest = mth(&leaf_hashes[start..start.saturating_add(width)]);
                let subtree = paths
                    .subtree_path(start as u64, width as u64)
                    .expect("subtree path");
                fs.create_exclusive(&subtree, &digest)
                    .expect("write subtree sidecar");
                start = start.saturating_add(width);
            }
            width = width.saturating_mul(2);
        }
    }
    let head_root = mth(&leaf_hashes);
    let prior_root = mth(&leaf_hashes[..prior_size as usize]);
    let anchor_pos = head_size.saturating_sub(2);
    let dep_pos = head_size.saturating_sub(1);
    let head = PublicationHead {
        tree_size: head_size,
        tree_root: head_root.clone(),
        frontier: vec![head_root.clone()],
        anchor_position: anchor_pos,
        anchor_payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&payloads[anchor_pos as usize]),
        },
        dependent_position: dep_pos,
        dependent_payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&payloads[dep_pos as usize]),
        },
        identity_size: 7,
        identity_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x32; 48],
        },
        cut_size: 40,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x31; 48],
        },
        heartbeat_serial: pairs,
        checkpoint_ms: pairs.saturating_mul(1_000),
        covered_through_ms: pairs.saturating_mul(1_000).saturating_sub(10),
    };
    fs.create_exclusive(
        paths.head(),
        &head.encode(&publication_pins()).expect("head encodes"),
    )
    .expect("write head");
    let prior_note = signed_note(ORIGIN, prior_size, &prior_root);
    let head_note = signed_note(ORIGIN, head_size, &head_root);
    let qpaths = quorum_paths();
    fs.create_exclusive(
        &qpaths.note_path(prior_size).expect("prior note"),
        &prior_note,
    )
    .expect("write prior note");
    if head_size != prior_size {
        fs.create_exclusive(&qpaths.note_path(head_size).expect("head note"), &head_note)
            .expect("write head note");
    }
    MultiPairFixture {
        fs,
        payloads,
        leaf_hashes,
        prior_size,
        head_size,
        prior_root,
        head_root,
        prior_note,
        head_note,
    }
}

fn warm_request(prior_size: u64, prior_note: &[u8]) -> PublicationProofRequest {
    PublicationProofRequest {
        entitlement: ProofServingEntitlement::FullDomainAudit,
        prior: Some(PriorPublicationNotePin {
            tree_size: prior_size,
            note_digest: note_digest(prior_note),
        }),
        additional_positions: BTreeSet::new(),
    }
}

fn serve_counted<S: StorageFs>(
    server: &mut ProofServingServer<S>,
    req: &PublicationProofRequest,
    verifier: &CountingSignatureVerifier,
) -> Result<PublicationProofResponse, ProofServingError> {
    server.serve_publication_proof(
        req,
        &Notes,
        &Hasher,
        &SignatureSource,
        verifier,
        &StrictKeys,
        &StrictSignatures,
    )
}

#[test]
fn at18_default_budget_warm_request_succeeds_without_historical_leaves() {
    // 16 pairs (32 leaves), well below default MAX_PUBLICATION_LEAVES (65,536).
    // Leaves 0..28 are absent; only boundary pair 28..30, suffix 30..32, and subtrees exist.
    let fixture = multi_pair_fixture(16, 15, false, true);
    let mut server = ProofServingServer::new(
        fixture.fs,
        publication_paths(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("default max_leaves server");
    let verifier = CountingSignatureVerifier::default();
    let response = serve_counted(
        &mut server,
        &warm_request(fixture.prior_size, &fixture.prior_note),
        &verifier,
    )
    .expect("warm request under default MAX_PUBLICATION_LEAVES uses sparse leaf loading");
    assert_eq!(response.start_position, 30);
    assert_eq!(response.covering_size, 32);
    assert_eq!(response.leaves.len(), 2);
    assert_eq!(response.leaves[0].position, 30);
    assert_eq!(response.leaves[1].position, 31);
    assert_eq!(verifier.count(), 4);

    let (mut inclusion_count, mut consistency_count) = (0usize, 0usize);
    for proof in &response.proofs {
        match &proof.proof {
            PublicationProofBody::Inclusion(p) => {
                inclusion_count = inclusion_count.saturating_add(1);
                let siblings: Vec<Vec<u8>> = p.siblings.iter().map(|s| s.to_vec()).collect();
                assert!(verify_inclusion(
                    &fixture.leaf_hashes[p.index as usize],
                    p.index,
                    p.size,
                    &siblings,
                    &fixture.head_root,
                ));
            }
            PublicationProofBody::Extension(c) => {
                consistency_count = consistency_count.saturating_add(1);
                let nodes: Vec<Vec<u8>> = c.nodes.iter().map(|n| n.to_vec()).collect();
                assert!(verify_consistency(
                    fixture.prior_size,
                    fixture.head_size,
                    &fixture.prior_root,
                    &fixture.head_root,
                    &nodes,
                ));
            }
        }
    }
    assert_eq!(inclusion_count, 2);
    assert_eq!(consistency_count, 1);
}

#[test]
fn at18_default_budget_warm_request_never_reads_or_verifies_leaves_before_prior_boundary() {
    // All 128 historical leaves AND subtree sidecars are present, head.tree_size <= 65,536.
    // Regression test: fails if serve_publication_proof resumes scanning leaves < start - 2.
    let fixture = multi_pair_fixture(64, 63, true, true);
    let tracked = ReadTrackingFs::new(fixture.fs);
    let mut server =
        ProofServingServer::new(tracked, publication_paths(), quorum_paths(), quorum_pins())
            .expect("default max_leaves server");
    let verifier = CountingSignatureVerifier::default();
    let response = serve_counted(
        &mut server,
        &warm_request(fixture.prior_size, &fixture.prior_note),
        &verifier,
    )
    .expect("warm request succeeds");

    assert_eq!(response.start_position, 126);
    assert_eq!(response.leaves.len(), 2);
    assert_eq!(
        verifier.count(),
        4,
        "expected only delta + 2 signature verifications on warm incremental request"
    );

    let paths = publication_paths();
    for historical_pos in 0..124u64 {
        let leaf_path = paths.leaf_path(historical_pos).expect("leaf path");
        assert_eq!(
            server.storage_mut().reads_for(&leaf_path),
            0,
            "historical leaf {historical_pos} before start - 2 must not be read"
        );
    }
    for loaded_pos in 124..128u64 {
        let leaf_path = paths.leaf_path(loaded_pos).expect("leaf path");
        assert_eq!(server.storage_mut().reads_for(&leaf_path), 1);
    }
    for (start, width) in [(0, 64), (64, 32), (96, 16), (112, 8), (120, 4)] {
        let subtree = paths.subtree_path(start, width).expect("subtree path");
        assert_eq!(server.storage_mut().reads_for(&subtree), 1);
    }
}

#[test]
fn at18_default_budget_missing_subtree_sidecar_returns_subtree_unavailable_503() {
    let fixture = multi_pair_fixture(4, 3, true, false);
    let mut server = ProofServingServer::new(
        fixture.fs,
        publication_paths(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("default max_leaves server");
    let verifier = CountingSignatureVerifier::default();
    let error = serve_counted(
        &mut server,
        &warm_request(fixture.prior_size, &fixture.prior_note),
        &verifier,
    )
    .expect_err("missing historical subtree sidecar must fail closed at every log size");
    assert_eq!(
        error,
        ProofServingError::SubtreeUnavailable { start: 0, width: 4 }
    );
    assert_eq!(error.code(), "ERR_PROOF_SERVING_SUBTREE_UNAVAILABLE");
    assert_eq!(error.http_status(), 503);
}

#[test]
fn at18_default_budget_strict_profile_validates_boundary_pairs_with_sparse_loading() {
    let mut fixture = multi_pair_fixture(8, 7, false, true);
    write_strict_bundle(&mut fixture.fs, &fixture.payloads, &fixture.prior_note);
    write_strict_bundle(&mut fixture.fs, &fixture.payloads, &fixture.head_note);

    let mut server = ProofServingServer::new(
        fixture.fs,
        publication_paths(),
        quorum_paths(),
        strict_pins(),
    )
    .expect("strict default max_leaves server");
    let verifier = CountingSignatureVerifier::default();
    let response = serve_counted(
        &mut server,
        &warm_request(fixture.prior_size, &fixture.prior_note),
        &verifier,
    )
    .expect("strict witness validation succeeds with only boundary + suffix leaves loaded");
    assert_eq!(response.start_position, 14);
    assert_eq!(response.leaves.len(), 2);
    assert_eq!(verifier.count(), 4);
}

#[test]
fn at18_default_budget_zero_delta_warm_request_uses_sparse_loading() {
    let fixture = multi_pair_fixture(8, 8, false, true);
    let mut server = ProofServingServer::new(
        fixture.fs,
        publication_paths(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("default max_leaves server");
    let verifier = CountingSignatureVerifier::default();
    let response = serve_counted(
        &mut server,
        &warm_request(fixture.prior_size, &fixture.prior_note),
        &verifier,
    )
    .expect("zero-delta warm request succeeds with sparse loading");
    assert_eq!(response.start_position, 16);
    assert!(response.leaves.is_empty());
    assert_eq!(verifier.count(), 2);
}

#[test]
fn at18_default_budget_warm_incremental_512_leaves_stays_bounded() {
    // 256 pairs (512 leaves), prior=510, head=512 (delta=2), default MAX_PUBLICATION_LEAVES.
    let fixture = multi_pair_fixture(256, 255, true, true);
    let tracked = ReadTrackingFs::new(fixture.fs);
    let mut server =
        ProofServingServer::new(tracked, publication_paths(), quorum_paths(), quorum_pins())
            .expect("default max_leaves server");
    let verifier = CountingSignatureVerifier::default();
    let response = serve_counted(
        &mut server,
        &warm_request(fixture.prior_size, &fixture.prior_note),
        &verifier,
    )
    .expect("warm incremental proof on 512-leaf log succeeds");

    assert_eq!(response.start_position, 510);
    assert_eq!(response.leaves.len(), 2);
    // Only 4 leaves (508..512) are verified instead of 512.
    assert_eq!(verifier.count(), 4);
    // 1 head + 2 notes + 4 leaves + 7 subtree sidecars (256..4) = 14 reads.
    assert_eq!(server.storage_mut().total_reads, 14);
}
