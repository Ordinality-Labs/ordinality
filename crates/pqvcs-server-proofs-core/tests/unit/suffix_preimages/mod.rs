use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::authority_event::{AuthorityEvent, Body, EventType};
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_ops_core::envelope_v2::{self, NativeHash};
use pqvcs_server_proofs_core::projected_carrier::{self, PrimarySlot};
use pqvcs_server_proofs_core::proof_preimage::{
    DependencyCensus, NativeHasher, ProofPreimageDictionary,
};
use pqvcs_wire::policy::Policy;
use std::collections::BTreeMap;

// Feature: m4-server-core, Property AT-02/AT-14: suffix and preimages bounded replay

use std::cell::RefCell;

use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::endorsement::Package;
use pqvcs_server_proofs_core::proof_preimage::{ClosurePayload, PreimageForm, PreimageItem};
use pqvcs_server_proofs_core::suffix_preimages::{
    check_primary_slot, check_projection_evidence, encode_id_list, encode_package_list,
    evidence_preimage, exactly_one, header_digest, initialize_state, install_bound_repo_policy,
    items_at, policy_state, validate_projection, validate_receipt, validate_sidecar,
    validate_sidecar_shape, validate_stop, verify_history, AuthorizationContext,
    HistoryAuthorization, HistoryErrorKind, HistoryInput, PolicySnapshot, ReplayStart, ReplayState,
    SuffixRow, WarmStart,
};
use pqvcs_wire::capsule;
use pqvcs_wire::policy::{Rule, Voter};
use pqvcs_wire_test_support::wire as e;

const DOMAIN: [u8; 16] = [0xd0; 16];
const JOURNAL: [u8; 16] = [0x01; 16];
const REPO: [u8; 16] = [0; 16];
const STAMP: u64 = 1_700_000_000_001;

fn test_hash(alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
    use aws_lc_rs::digest;
    let algorithm = match alg {
        HashAlg::Sha384 => &digest::SHA384,
        HashAlg::Sha512 => &digest::SHA512,
    };
    Some(digest::digest(algorithm, bytes).as_ref().to_vec())
}

#[derive(Debug)]
struct TestHasher;
impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        test_hash(alg, bytes)
    }
}
static HASHER: TestHasher = TestHasher;

fn h(bytes: &[u8]) -> Vec<u8> {
    test_hash(HashAlg::Sha384, bytes).expect("test hash")
}

fn identity_root(leaves: &[Vec<u8>]) -> Vec<u8> {
    match leaves {
        [] => h(b""),
        [leaf] => h(&[&[0], leaf.as_slice()].concat()),
        _ => {
            let mut split = 1usize;
            while split.saturating_mul(2) < leaves.len() {
                split *= 2;
            }
            h(&[
                &[1],
                identity_root(&leaves[..split]).as_slice(),
                identity_root(&leaves[split..]).as_slice(),
            ]
            .concat())
        }
    }
}

fn typed_pk(fill: u8) -> Vec<u8> {
    let mut inner = e::b(b"ML-DSA-87");
    inner.extend(e::b(&vec![fill; 2592]));
    inner
}

fn policy_bytes(voter_account: u8) -> Vec<u8> {
    let policy = Policy {
        domain: DOMAIN,
        repo: None,
        epoch: 0,
        previous: Vec::new(),
        proposer_account: [0x10; 16],
        proposer_key: [0x11; 48],
        update_threshold: 1,
        voters: vec![Voter {
            account: [voter_account; 16],
            typed_pk: typed_pk(1),
            role: 1,
        }],
        e5_human: 1,
        e5_agent: 2,
        wait_enabled: false,
        max_requests: 8,
        request_lifetime_ms: 3_600_000,
        rules: vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }],
    };
    policy.encode().expect("valid policy")
}

fn recovery() -> Vec<u8> {
    let admin = |a: u8| {
        let mut v = e::d(a);
        v.extend(e::b(&[a; 8]));
        v
    };
    [
        e::u(2),
        e::u(2),
        e::u(1),
        e::list(&[admin(1), admin(2)]),
        e::b(b""),
        e::b(b"notice-pk"),
    ]
    .concat()
}

fn roster() -> Vec<u8> {
    let op = |a: u8| {
        let mut v = e::d(a);
        v.extend(e::list(&[e::b(b"note-a"), e::b(b"note-b")]));
        v.extend(e::b(b"strict-pk"));
        v.extend(e::b(b"monitor-pk"));
        v
    };
    [
        e::d(0x50),
        e::b(b"example.org/log"),
        e::u(0),
        e::u(1),
        e::u(2),
        e::list(&[op(1), op(2), op(3)]),
    ]
    .concat()
}

fn cut(kind: u64, log: u8) -> Vec<u8> {
    [
        e::u(kind),
        e::d(log),
        e::u(10),
        e::id384(0x11),
        e::k(0x12),
        e::k(0x13),
        e::k(0x14),
    ]
    .concat()
}

fn prefix(ty: u64, seq: u64, prev: &[u8]) -> Vec<u8> {
    [
        pqvcs_server_identity::authority_event::TAG.to_vec(),
        e::u(ty),
        e::b(&DOMAIN),
        e::u(seq),
        e::b(prev),
    ]
    .concat()
}

fn genesis_event(policy: &[u8]) -> Vec<u8> {
    let mut out = prefix(0, 0, b"");
    let mut typed = e::b(b"ML-DSA-87");
    typed.extend(e::b(&[0x77; 32]));
    out.extend(
        [
            e::d(0x01),
            e::d(0x02),
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(b"sha384"),
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(b"HSS-LMS-SHA256-H15-W4"),
            e::b(&[0x60; 60]),
            e::k(0x61),
            e::b(b"us-east-1"),
            e::b(&recovery()),
            e::b(policy),
            e::list(&[e::k(0x21), e::k(0x22)]),
            e::b(b"origin"),
            e::k(0x30),
            e::u(2),
            e::list(&[cut(1, 5), cut(2, 3)]),
            e::u(1_700_000_000_000),
            e::d(0x40),
            e::k(0x41),
            e::b(&typed),
            e::u(0),
            e::b(&roster()),
            e::u(1),
        ]
        .concat(),
    );
    out
}

fn package() -> Package {
    Package {
        role: Role::OriginalSubject,
        signer: Digest48::from_array([0x33; 48]),
        sig_alg: b"ML-DSA-87".to_vec(),
        sig: vec![0x5a; 8],
    }
}

#[allow(clippy::too_many_arguments)]
fn envelope_bytes(
    index: u64,
    repo: &[u8; 16],
    seq: u64,
    payload_digest: &[u8],
    evidence_digest: &[u8],
    policy_digest: &[u8],
    time_digest: &[u8],
    identity_size: u64,
    identity_root: &[u8],
) -> Vec<u8> {
    [
        pqvcs_server_ops_core::envelope_v2::TAG.to_vec(),
        e::u(index),
        e::b(&[0; 48]),
        e::b(payload_digest),
        e::b(&h(&package().sig)),
        e::u(STAMP),
        e::u(identity_size),
        e::b(b""),
        e::b(&DOMAIN),
        e::b(&JOURNAL),
        e::u(seq),
        e::b(repo),
        e::b(b""),
        e::b(evidence_digest),
        e::b(policy_digest),
        e::b(time_digest),
        e::u(identity_size),
        e::b(identity_root),
    ]
    .concat()
}

#[allow(clippy::too_many_arguments)]
fn pb_bytes(
    candidate: &[u8],
    repo: &[u8; 16],
    index: u64,
    envelope_digest: &[u8],
    identity_size: u64,
    identity_root: &[u8],
    policy_digest: &[u8],
    decision_digest: &[u8],
    evidence_digest: &[u8],
    object_digest: &[u8],
) -> Vec<u8> {
    [
        e::d(0x01),
        e::d(0x02),
        e::k(0x33),
        e::b(candidate),
        e::b(repo),
        e::b(&[0; 48]),
        e::b(&[0; 48]),
        e::u(index),
        e::b(envelope_digest),
        e::u(identity_size),
        e::b(identity_root),
        e::b(policy_digest),
        e::b(decision_digest),
        e::b(evidence_digest),
        e::b(object_digest),
        e::k(0x33),
        e::u(STAMP),
    ]
    .concat()
}

#[allow(dead_code)]
struct ProjectionFixture {
    item: PreimageItem,
    closure_item: PreimageItem,
    header: Vec<u8>,
}

fn projection_event(
    seq: u64,
    prev: &[u8],
    policy: &[u8],
    identity_root: &[u8],
) -> ProjectionFixture {
    let mut payload = pqvcs_server_identity::identity_v2::TAG.to_vec();
    payload.extend_from_slice(b"identity-delta-");
    payload.push(seq as u8);
    projection_for(seq, prev, policy, seq - 1, identity_root, 1, REPO, payload)
}

#[allow(clippy::too_many_arguments)]
fn projection_for(
    seq: u64,
    prev: &[u8],
    policy: &[u8],
    identity_size: u64,
    identity_root: &[u8],
    event: u64,
    repo: [u8; 16],
    payload: Vec<u8>,
) -> ProjectionFixture {
    let candidate = h(&payload);
    let mut packages = vec![package()];
    packages[0].signer = Digest48::from_array([0x33; 48]);
    let evidence_digest = h(&evidence_preimage(&[], &packages));
    let policy_digest = h(policy);
    let decision = [b"decision-".as_slice(), &[seq as u8]].concat();
    let decision_digest = h(&decision);
    let mut time_material = [e::u(0), e::u(STAMP), e::u(0)].concat();
    time_material.extend(e::b(b"sha384"));
    time_material.extend(e::b(&policy_digest));
    let time_digest = h(&time_material);
    let object_preimage = encode_id_list(&[]);
    let object_digest = h(&object_preimage);
    let envelope = envelope_bytes(
        seq.saturating_sub(1),
        &repo,
        seq,
        &candidate,
        &evidence_digest,
        &policy_digest,
        &time_digest,
        identity_size,
        identity_root,
    );
    let envelope_digest = h(&envelope);
    let pb = pb_bytes(
        &candidate,
        &repo,
        seq.saturating_sub(1),
        &envelope_digest,
        identity_size,
        identity_root,
        &policy_digest,
        &decision_digest,
        &evidence_digest,
        &object_digest,
    );
    let mut header = prefix(event, seq, prev);
    header.extend(pb);
    let closure_payload = ClosurePayload {
        objects: Vec::new(),
        decision_tuple: decision,
        time_material,
        policy_payload: policy.to_vec(),
    }
    .encode()
    .expect("closure");
    let item = PreimageItem {
        seq,
        form: PreimageForm::ProjectedEntry,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: candidate,
        },
        payload,
        envelope,
        packages,
        evidence: Vec::new(),
    };
    let closure_item = PreimageItem {
        seq,
        form: PreimageForm::PbClosure,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: h(&closure_payload),
        },
        payload: closure_payload,
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    };
    ProjectionFixture {
        item,
        closure_item,
        header,
    }
}

fn row(seq: u64, header: &[u8]) -> Vec<u8> {
    [e::u(seq), e::b(header)].concat()
}

fn manifest_bytes(seq: u64) -> Vec<u8> {
    [
        e::u(2),
        e::b(&DOMAIN),
        e::b(&[0xa0; 16]),
        e::id384(0x10),
        e::id384(0x11),
        e::u(seq),
        e::u(1),
        e::list(&[]),
        e::list(&[]),
    ]
    .concat()
}

fn section(kind: u64, items: &[Vec<u8>]) -> Vec<u8> {
    let wrapped: Vec<Vec<u8>> = items.iter().map(|item| e::b(item)).collect();
    let mut out = e::u(kind);
    out.extend(e::b(&e::list(&wrapped)));
    out
}

fn capsule_bytes(rows: &[Vec<u8>], preimages: &[Vec<u8>], seq: u64) -> Vec<u8> {
    let sections: Vec<Vec<u8>> = (1..=12u64)
        .map(|kind| match kind {
            5 => section(5, rows),
            6 => section(6, preimages),
            _ => section(kind, &[]),
        })
        .collect();
    let mut out = capsule::TAG.to_vec();
    out.extend(e::u(capsule::KIND_PROVENANCE_RECEIPT));
    out.extend(e::b(&manifest_bytes(seq)));
    out.extend(e::k(0x77));
    out.extend(e::list(&sections));
    out
}

struct Fixture {
    bytes: Vec<u8>,
    policy: Vec<u8>,
    rows: Vec<Vec<u8>>,
    preimages: Vec<Vec<u8>>,
    genesis_digest: Vec<u8>,
    header1: Vec<u8>,
}

fn fixture() -> Fixture {
    let policy = policy_bytes(0x20);
    let genesis = genesis_event(&policy);
    let genesis_row = SuffixRow {
        seq: 0,
        header: genesis.clone(),
        event: pqvcs_server_identity::authority_event::decode(&genesis, &ProfileSet::all())
            .expect("genesis decodes"),
    };
    let genesis_digest = header_digest(&HASHER, HashAlg::Sha384, &genesis_row).expect("digest");
    let root0 = h(b"");
    let p1 = projection_event(1, &genesis_digest, &policy, &root0);
    let root1 = h(&[&[0], p1.item.envelope.as_slice()].concat());
    let row1 = SuffixRow {
        seq: 1,
        header: p1.header.clone(),
        event: pqvcs_server_identity::authority_event::decode(&p1.header, &ProfileSet::all())
            .expect("p1 decodes"),
    };
    let digest1 = header_digest(&HASHER, HashAlg::Sha384, &row1).expect("digest");
    let p2 = projection_event(2, &digest1, &policy, &root1);
    let rows = vec![row(0, &genesis), row(1, &p1.header), row(2, &p2.header)];
    let mut preimages = vec![
        p1.item.encode().expect("item"),
        p1.closure_item.encode().expect("closure"),
        p2.item.encode().expect("item"),
        p2.closure_item.encode().expect("closure"),
    ];
    preimages.sort();
    let bytes = capsule_bytes(&rows, &preimages, 2);
    Fixture {
        bytes,
        policy,
        rows,
        preimages,
        genesis_digest,
        header1: p1.header,
    }
}

type SeenPackage = (u64, [u8; 48], Vec<u8>, u64);

#[derive(Debug, Default)]
struct Oracle {
    seen: RefCell<Vec<SeenPackage>>,
    accept: bool,
    identity_envelopes: RefCell<Vec<Vec<u8>>>,
}

impl HistoryAuthorization for Oracle {
    fn verify_event(
        &self,
        _context: &AuthorizationContext<'_>,
        event: &AuthorityEvent,
        packages: &[Package],
        _evidence: &[PreimageItem],
    ) -> Option<bool> {
        Some(self.accept && (!packages.is_empty() || event.event_type == EventType::RepoBound))
    }
    fn verify_package(
        &self,
        context: &AuthorizationContext<'_>,
        package: &Package,
    ) -> Option<bool> {
        self.seen.borrow_mut().push((
            context.seq,
            package.signer.to_array(),
            context.old_policy_digest.to_vec(),
            context.policy_epoch,
        ));
        Some(self.accept && package.signer.as_bytes() == &[0x33; 48])
    }

    fn advance_identity(
        &self,
        journal: &[u8; 16],
        _seq: u64,
        pre_size: u64,
        pre_root: &[u8],
        envelope: &[u8],
    ) -> Option<(u64, Vec<u8>)> {
        let mut leaves = self.identity_envelopes.borrow_mut();
        if *journal != JOURNAL
            || leaves.len() as u64 != pre_size
            || identity_root(&leaves) != pre_root
        {
            return None;
        }
        leaves.push(envelope.to_vec());
        Some((pre_size.checked_add(1)?, identity_root(&leaves)))
    }
}

struct NoAppendProof;
impl HistoryAuthorization for NoAppendProof {
    fn verify_event(
        &self,
        _context: &AuthorizationContext<'_>,
        _event: &AuthorityEvent,
        _packages: &[Package],
        _evidence: &[PreimageItem],
    ) -> Option<bool> {
        Some(true)
    }
    fn verify_package(
        &self,
        _context: &AuthorizationContext<'_>,
        _package: &Package,
    ) -> Option<bool> {
        Some(true)
    }
}

struct BadAppendState;
impl HistoryAuthorization for BadAppendState {
    fn verify_event(
        &self,
        _context: &AuthorizationContext<'_>,
        _event: &AuthorityEvent,
        _packages: &[Package],
        _evidence: &[PreimageItem],
    ) -> Option<bool> {
        Some(true)
    }
    fn verify_package(
        &self,
        _context: &AuthorizationContext<'_>,
        _package: &Package,
    ) -> Option<bool> {
        Some(true)
    }
    fn advance_identity(
        &self,
        _journal: &[u8; 16],
        _seq: u64,
        pre_size: u64,
        _pre_root: &[u8],
        _envelope: &[u8],
    ) -> Option<(u64, Vec<u8>)> {
        Some((pre_size + 2, vec![0x55; 48]))
    }
}

fn input<'a>(
    start: &'a ReplayStart,
    oracle: &'a Oracle,
    profiles: &'a ProfileSet,
) -> HistoryInput<'a> {
    HistoryInput {
        profiles,
        hasher: &HASHER,
        authorization: oracle,
        start,
        required_cover_seq: 2,
    }
}

fn decoded_row(header: &[u8]) -> SuffixRow {
    let event = pqvcs_server_identity::authority_event::decode(header, &ProfileSet::all()).unwrap();
    SuffixRow {
        seq: event.seq,
        header: header.to_vec(),
        event,
    }
}

fn cold_state() -> ReplayState {
    let genesis = decoded_row(&genesis_event(&policy_bytes(0x20)));
    initialize_state(
        &genesis,
        &input(&ReplayStart::Cold, &Oracle::default(), &ProfileSet::all()),
    )
    .unwrap()
}

fn binding_payload(
    repo: [u8; 16],
    log: [u8; 16],
    home: [u8; 16],
    region: &[u8],
    template: &[u8],
) -> Vec<u8> {
    [
        pqvcs_server_identity::repo_binding::TAG.to_vec(),
        e::b(&DOMAIN),
        e::b(&JOURNAL),
        e::b(&repo),
        e::b(&log),
        e::u(0),
        e::b(&home),
        e::d(0x20),
        e::b(b"sha384"),
        e::b(template),
        e::b(region),
        e::k(0x55),
    ]
    .concat()
}

struct QuorumOracle;
impl HistoryAuthorization for QuorumOracle {
    fn verify_package(
        &self,
        _context: &AuthorizationContext<'_>,
        _package: &Package,
    ) -> Option<bool> {
        Some(true)
    }

    fn verify_event(
        &self,
        _context: &AuthorizationContext<'_>,
        _event: &AuthorityEvent,
        packages: &[Package],
        _evidence: &[PreimageItem],
    ) -> Option<bool> {
        let approvers: std::collections::BTreeSet<_> = packages
            .iter()
            .filter(|package| package.role == Role::AdminApprove)
            .map(|package| package.signer)
            .collect();
        Some(approvers.len() >= 2)
    }
}

mod part_1;
mod part_2;
