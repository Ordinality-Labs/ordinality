//! Sparse leaf loading regression, integration, and measurement tests for
//! `ProofServingServer::serve_publication_proof` under the default
//! `MAX_PUBLICATION_LEAVES` budget.

use aws_lc_rs::digest;
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{
    PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind, CheckpointPin};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_proofs::native_role_paths::NativeHeadSignatureVerifier;
use pqvcs_server_proofs::note_time::{parse_publication_note, NoteSignatureVerifier};
use pqvcs_server_proofs::proof_serving::{
    CheckpointSignature, CheckpointSignatureSource, PriorPublicationNotePin,
    ProofServingEntitlement, ProofServingError, ProofServingServer, PublicationProofRequest,
};
use pqvcs_server_proofs::publication_pair::{PublicationHead, PublicationPaths, PublicationPins};
use pqvcs_server_proofs::publication_roles::PublicationProofBody;
use pqvcs_server_proofs::witness_quorum::WitnessQuorumPins;
use pqvcs_server_sim::SimFs;
use pqvcs_server_sim_test_support as common;
use pqvcs_wire::signer_roster::{Operator, Roster};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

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
fn split_point(n: usize) -> usize {
    let mut k = 1usize;
    while k.saturating_mul(2) < n {
        k = k.saturating_mul(2);
    }
    k
}
fn mth(leaves: &[Vec<u8>]) -> Vec<u8> {
    match leaves.len() {
        0 => sha256(&[]),
        1 => leaves.first().cloned().expect("one leaf"),
        n => {
            let k = split_point(n);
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
        _checkpoint: &checkpoint_v2::CheckpointV2,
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
        _checkpoint: &checkpoint_v2::CheckpointV2,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        (algorithm == COMPOSITE_ALG).then_some(signature == SIGNATURE)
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
        u64be(if kind == 2 { 0 } else { position - 1 }),
        b(if kind == 2 { b"" } else { anchor_hash }),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}

fn payloads_for_pairs(pairs: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(usize::try_from(pairs.saturating_mul(2)).unwrap_or(0));
    for pair in 0..pairs {
        let pos = pair.saturating_mul(2);
        let time = pair.saturating_add(1).saturating_mul(1_000);
        let serial = pair.saturating_add(1);
        let anchor = checkpoint(IDENTITY_LOG, 2, serial, pos, b"", time);
        let dep = checkpoint(
            JOURNAL_LOG,
            3,
            serial,
            pos.saturating_add(1),
            &sha384(&anchor),
            time,
        );
        out.push(anchor);
        out.push(dep);
    }
    out
}

fn signed_note(origin: &[u8], size: u64, root: &[u8]) -> Vec<u8> {
    let mut out = origin.to_vec();
    out.extend_from_slice(b"\n");
    out.extend_from_slice(size.to_string().as_bytes());
    out.extend_from_slice(b"\n");
    out.extend_from_slice(&base64_encode(root));
    out.extend_from_slice(
        b"\n\n\xE2\x80\x94 pub MTIzNA==\n\xE2\x80\x94 op1 MTIzNA==\n\xE2\x80\x94 op2 MTIzNA==\n",
    );
    out
}

fn note_digest(note: &[u8]) -> [u8; 32] {
    parse_publication_note(note, 0)
        .expect("note parses")
        .digest32
}

fn write_strict_bundle_for_note(fs: &mut SimFs, payloads: &[Vec<u8>], note: &[u8]) {
    let parsed = parse_publication_note(note, 0).expect("note parses");
    let digest = sha384(&parsed.note_text);
    let pins = publication_pins();
    let first = usize::try_from(parsed.tree_size).expect("size") - 2;
    let mut items = Vec::new();
    for (payload, pin) in [
        (&payloads[first], &pins.identity),
        (&payloads[first + 1], &pins.dependent),
    ] {
        let cp = checkpoint_v2::decode(payload, &pins.profiles, pin).expect("checkpoint");
        let payload_id = sha384(payload);
        for op in [1u8, 2] {
            let stmt = witness_payload_with_key(
                &cp,
                &payload_id,
                op,
                operator_key(op.saturating_add(20)),
                &digest,
            );
            items.push([b(&stmt), b(ALG_STRICT), b(b"ok")].concat());
        }
    }
    let mut out = STRICT_BUNDLE_TAG.to_vec();
    out.extend(u64be(1));
    out.extend((items.len() as u32).to_be_bytes());
    for item in &items {
        out.extend(b(item));
    }
    fs.create_exclusive(
        &quorum_paths()
            .strict_path(parsed.tree_size)
            .expect("strict path"),
        &out,
    )
    .expect("write strict bundle");
}

fn verify_inclusion(leaf: &[u8], index: u64, size: u64, proof: &[Vec<u8>], root: &[u8]) -> bool {
    let (mut f, mut s, mut r) = (index, size.saturating_sub(1), leaf.to_vec());
    for p in proof {
        if s == 0 {
            return false;
        }
        if !f.is_multiple_of(2) || f == s {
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
    let (mut f, mut s) = (old_size - 1, new_size - 1);
    while !f.is_multiple_of(2) {
        f /= 2;
        s /= 2;
    }
    let Some((seed, rest)) = path.split_first() else {
        return false;
    };
    let (mut fr, mut sr) = (seed.to_vec(), seed.to_vec());
    for c in rest {
        if s == 0 {
            return false;
        }
        if !f.is_multiple_of(2) || f == s {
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

/// Persists every aligned power-of-two interior subtree `(start, width)` with
/// `width >= 2` and `start + width <= tree_size`, matching `ensure_pair_objects`.
fn write_all_subtrees(fs: &mut SimFs, paths: &PublicationPaths, leaf_hashes: &[Vec<u8>]) {
    let n = leaf_hashes.len();
    let mut width = 2usize;
    while width <= n {
        let mut start = 0usize;
        while start.saturating_add(width) <= n {
            let hash = mth(&leaf_hashes[start..start + width]);
            fs.create_exclusive(
                &paths
                    .subtree_path(start as u64, width as u64)
                    .expect("subtree path"),
                &hash,
            )
            .expect("write subtree sidecar");
            start = start.saturating_add(width);
        }
        width = width.saturating_mul(2);
    }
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

fn build_multi_pair_fixture(
    pairs: u64,
    prior_size: u64,
    first_leaf_written: u64,
    write_subtrees: bool,
) -> MultiPairFixture {
    let head_size = pairs.saturating_mul(2);
    let payloads = payloads_for_pairs(pairs);
    let leaf_hashes: Vec<Vec<u8>> = payloads.iter().map(|p| leaf_hash(p)).collect();
    let mut fs = SimFs::new();
    let paths = publication_paths();
    for pos in first_leaf_written..head_size {
        fs.create_exclusive(
            &paths.leaf_path(pos).expect("leaf path"),
            &payloads[pos as usize],
        )
        .expect("write leaf");
    }
    if write_subtrees {
        write_all_subtrees(&mut fs, &paths, &leaf_hashes);
    }
    let head_root = mth(&leaf_hashes);
    let prior_root = mth(&leaf_hashes[..prior_size as usize]);
    let (anchor_pos, dep_pos) = (head_size - 2, head_size - 1);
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
        &qpaths.note_path(prior_size).expect("prior note path"),
        &prior_note,
    )
    .expect("write prior note");
    if head_size != prior_size {
        fs.create_exclusive(
            &qpaths.note_path(head_size).expect("head note path"),
            &head_note,
        )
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

/// Counting wrapper around `SimFs` tracking unique object reads (`offset == 0`).
struct CountingFs {
    inner: SimFs,
    object_reads: BTreeMap<String, u64>,
}
impl CountingFs {
    fn new(inner: SimFs) -> Self {
        Self {
            inner,
            object_reads: BTreeMap::new(),
        }
    }
    fn total_object_reads(&self) -> u64 {
        self.object_reads.values().sum()
    }
    fn read_count(&self, path: &StoragePath) -> u64 {
        self.object_reads
            .get(&String::from_utf8_lossy(&path.as_bytes()).into_owned())
            .copied()
            .unwrap_or(0)
    }
    fn subtree_object_reads(&self) -> u64 {
        self.object_reads
            .iter()
            .filter(|(k, _)| k.contains("/nodes/"))
            .map(|(_, v)| *v)
            .sum()
    }
    fn leaf_object_reads(&self) -> u64 {
        self.object_reads
            .iter()
            .filter(|(k, _)| k.starts_with("pub/leaves/") && !k.contains("/nodes/"))
            .map(|(_, v)| *v)
            .sum()
    }
}
impl StorageFs for CountingFs {
    fn max_read_bytes(&self) -> usize {
        self.inner.max_read_bytes()
    }
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        if offset == 0 {
            let key = String::from_utf8_lossy(&path.as_bytes()).into_owned();
            let entry = self.object_reads.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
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

fn serve_with_verifier<S: StorageFs>(
    server: &mut ProofServingServer<S>,
    req: &PublicationProofRequest,
    verifier: &CountingSignatureVerifier,
) -> Result<pqvcs_server_proofs::proof_serving::PublicationProofResponse, ProofServingError> {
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
fn at18_default_budget_warm_proof_succeeds_without_historical_leaves() {
    // Default MAX_PUBLICATION_LEAVES (65,536), head.tree_size = 8 <= 65,536,
    // prior.tree_size = 6 >= 4, and historical leaves 0..4 are absent.
    let fixture = build_multi_pair_fixture(4, 6, 4, true);
    let mut server = ProofServingServer::new(
        fixture.fs,
        publication_paths(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("valid default-budget server");
    let verifier = CountingSignatureVerifier::default();
    let req = warm_request(fixture.prior_size, &fixture.prior_note);
    let response = serve_with_verifier(&mut server, &req, &verifier)
        .expect("warm proof under default max_leaves uses sparse sidecars");

    assert_eq!(response.start_position, 6);
    assert_eq!(response.covering_size, 8);
    assert_eq!(response.leaves.len(), 2);
    assert_eq!(
        verifier.count(),
        4,
        "only prior boundary pair + delta leaves"
    );

    let (mut consistency_count, mut inclusion_count) = (0usize, 0usize);
    for proof in &response.proofs {
        match &proof.proof {
            PublicationProofBody::Inclusion(inc) => {
                inclusion_count = inclusion_count.saturating_add(1);
                let siblings: Vec<Vec<u8>> = inc.siblings.iter().map(|s| s.to_vec()).collect();
                assert!(verify_inclusion(
                    &fixture.leaf_hashes[inc.index as usize],
                    inc.index,
                    inc.size,
                    &siblings,
                    &fixture.head_root,
                ));
            }
            PublicationProofBody::Extension(ext) => {
                consistency_count = consistency_count.saturating_add(1);
                let nodes: Vec<Vec<u8>> = ext.nodes.iter().map(|n| n.to_vec()).collect();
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
fn at18_default_budget_warm_proof_regression_never_reads_leaves_before_prior_minus_two() {
    // 64 pairs = 128 leaves (well below default MAX_PUBLICATION_LEAVES = 65,536).
    // Incremental request from prior = 126 to head = 128 (delta = 2) must only
    // read leaves 124..128 (4 leaves) and 5 subtree sidecars:
    // (0,64), (64,32), (96,16), (112,8), (120,4).
    let fixture = build_multi_pair_fixture(64, 126, 0, true);
    let paths = publication_paths();
    let mut server = ProofServingServer::new(
        CountingFs::new(fixture.fs),
        paths.clone(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("valid default-budget server");
    let verifier = CountingSignatureVerifier::default();
    let req = warm_request(fixture.prior_size, &fixture.prior_note);

    let started = Instant::now();
    let response =
        serve_with_verifier(&mut server, &req, &verifier).expect("warm proof on 128-leaf log");
    let elapsed = started.elapsed();

    let leaf_reads = server.storage_mut().leaf_object_reads();
    let subtree_reads = server.storage_mut().subtree_object_reads();
    let total_reads = server.storage_mut().total_object_reads();
    let sig_verifications = verifier.count();
    eprintln!(
        "[sparse-measurement 128-leaf delta=2] total_object_reads={total_reads} leaf_reads={leaf_reads} subtree_reads={subtree_reads} sig_verifications={sig_verifications} elapsed_us={}",
        elapsed.as_micros()
    );

    assert_eq!(response.start_position, 126);
    assert_eq!(response.leaves.len(), 2);
    for pos in 0..124u64 {
        let lp = paths.leaf_path(pos).expect("leaf path");
        assert_eq!(
            server.storage_mut().read_count(&lp),
            0,
            "regression: historical leaf {pos} before start-2 was read under default max_leaves"
        );
    }
    assert_eq!(leaf_reads, 4, "expected exactly delta + 2 leaf reads");
    assert_eq!(
        subtree_reads, 5,
        "expected O(log N) = 5 subtree sidecar reads"
    );
    assert_eq!(
        sig_verifications, 4,
        "expected delta + 2 signature verifications"
    );
}

#[test]
fn at18_default_budget_missing_historical_subtree_fails_closed_with_503() {
    let fixture = build_multi_pair_fixture(4, 6, 0, false);
    let mut server = ProofServingServer::new(
        fixture.fs,
        publication_paths(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("valid default-budget server");
    let verifier = CountingSignatureVerifier::default();
    let req = warm_request(fixture.prior_size, &fixture.prior_note);
    let error = serve_with_verifier(&mut server, &req, &verifier)
        .expect_err("missing historical subtree sidecar must fail closed at every tree size");

    assert_eq!(
        error,
        ProofServingError::SubtreeUnavailable { start: 0, width: 4 }
    );
    assert_eq!(error.code(), "ERR_PROOF_SERVING_SUBTREE_UNAVAILABLE");
    assert_eq!(error.http_status(), 503);
}

#[test]
fn at18_default_budget_strict_policy_and_zero_delta_work_with_sparse_loading() {
    let mut fixture = build_multi_pair_fixture(4, 6, 4, true);
    write_strict_bundle_for_note(&mut fixture.fs, &fixture.payloads, &fixture.prior_note);
    write_strict_bundle_for_note(&mut fixture.fs, &fixture.payloads, &fixture.head_note);

    let mut server = ProofServingServer::new(
        fixture.fs,
        publication_paths(),
        quorum_paths(),
        strict_pins(),
    )
    .expect("valid strict default-budget server");
    let verifier = CountingSignatureVerifier::default();
    let req = warm_request(fixture.prior_size, &fixture.prior_note);
    let response = serve_with_verifier(&mut server, &req, &verifier)
        .expect("strict policy succeeds with only boundary pair + suffix loaded");
    assert_eq!(response.leaves.len(), 2);
    assert_eq!(verifier.count(), 4);

    // Zero-delta warm request (prior.tree_size == head.tree_size == 8) with leaves 0..6 absent.
    let zero_delta = build_multi_pair_fixture(4, 8, 6, true);
    let mut zero_server = ProofServingServer::new(
        zero_delta.fs,
        publication_paths(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("valid zero-delta server");
    let zero_verifier = CountingSignatureVerifier::default();
    let zero_req = warm_request(zero_delta.prior_size, &zero_delta.prior_note);
    let zero_resp = serve_with_verifier(&mut zero_server, &zero_req, &zero_verifier)
        .expect("zero-delta warm request succeeds sparsely");
    assert_eq!(zero_resp.start_position, 8);
    assert!(zero_resp.leaves.is_empty());
    assert_eq!(zero_verifier.count(), 2);
}

#[test]
fn at18_default_budget_warm_proof_with_historical_additional_position_is_sparse() {
    let fixture = build_multi_pair_fixture(8, 14, 0, true);
    let mut server = ProofServingServer::new(
        CountingFs::new(fixture.fs),
        publication_paths(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("valid server");
    let verifier = CountingSignatureVerifier::default();
    let mut req = warm_request(fixture.prior_size, &fixture.prior_note);
    req.additional_positions.insert(1);
    let response = serve_with_verifier(&mut server, &req, &verifier)
        .expect("warm proof with historical additional position");

    assert_eq!(response.leaves.len(), 2);
    // Leaves 12..16 loaded in load_leaves (4 sig verifications); sparse_mth reads leaf 0 and leaf 1
    // to prove position 1 inside (0, 2), and sidecars for (2,2), (4,4), (8,4).
    assert_eq!(verifier.count(), 4);
    assert_eq!(server.storage_mut().leaf_object_reads(), 6);
    assert_eq!(server.storage_mut().subtree_object_reads(), 3);
}
