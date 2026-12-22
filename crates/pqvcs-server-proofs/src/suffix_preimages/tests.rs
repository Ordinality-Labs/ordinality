// Feature: m4-server-core, Property AT-02/AT-14: suffix and preimages bounded replay

use std::cell::RefCell;

use super::*;
use crate::proof_preimage::{ClosurePayload, PreimageForm, PreimageItem};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::endorsement::Package;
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
        pqvcs_server_ops::envelope_v2::TAG.to_vec(),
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

#[test]
fn at02_cold_suffix_and_preimages_verify_in_occurrence_order() {
    let fixture = fixture();
    let capsule = capsule::decode(&fixture.bytes).expect("capsule");
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let verified = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .expect("valid history");
    assert_eq!(
        (verified.first_seq, verified.last_seq, verified.event_count),
        (0, 2, 3)
    );
    assert_eq!(verified.census.projected_entries.len(), 2);
    assert_eq!(verified.census.closures.len(), 2);
    assert_eq!(verified.final_policies.get(&None), Some(&fixture.policy));
    assert_eq!(verified.warm_start, None);
    assert_eq!(verified.end_start.first_seq, 3);
    assert_eq!(verified.end_start.bindings, BTreeMap::new());
    assert_eq!(
        verified
            .end_start
            .policies
            .first()
            .map(|policy| &policy.payload),
        Some(&fixture.policy)
    );
    let seen = oracle.seen.borrow();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|(seq, signer, policy, epoch)| {
        *signer == [0x33; 48]
            && *epoch == 0
            && *policy == h(&fixture.policy)
            && (*seq == 1 || *seq == 2)
    }));
}

#[test]
fn at02_identity_commit_requires_authenticated_append_state() {
    let fixture = fixture();
    let capsule = capsule::decode(&fixture.bytes).expect("capsule");
    let authorization = NoAppendProof;
    let error = verify_history(
        &capsule,
        &HistoryInput {
            profiles: &ProfileSet::all(),
            hasher: &HASHER,
            authorization: &authorization,
            start: &ReplayStart::Cold,
            required_cover_seq: 2,
        },
    )
    .expect_err("identity append proof is required");
    assert_eq!(error.kind, HistoryErrorKind::NotEnabled);
    assert_eq!(error.field, "projection.identity-append-proof");
    assert_eq!(error.seq, Some(1));
}

#[test]
fn at02_identity_commit_rejects_inconsistent_append_state() {
    let fixture = fixture();
    let capsule = capsule::decode(&fixture.bytes).expect("capsule");
    let authorization = BadAppendState;
    let error = verify_history(
        &capsule,
        &HistoryInput {
            profiles: &ProfileSet::all(),
            hasher: &HASHER,
            authorization: &authorization,
            start: &ReplayStart::Cold,
            required_cover_seq: 2,
        },
    )
    .expect_err("append proof must return exactly the next tree size");
    assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
    assert_eq!(error.field, "projection.identity-append-state");
    assert_eq!(error.seq, Some(1));
}

#[test]
fn at02_sha512_journal_accepts_sha384_sidecar_commitment() {
    let policy = policy_bytes(0x20);
    let mut packages = vec![package()];
    packages[0].signer = Digest48::from_array([0x33; 48]);
    let auth_digest = h(&encode_package_list(&packages));
    let prior = test_hash(HashAlg::Sha512, b"prior").unwrap();
    let mut payload = prefix(7, 1, &prior);
    payload.extend(
        [
            e::b(&JOURNAL),
            e::u(1),
            e::d(0x66),
            e::u(1),
            e::k(0x67),
            e::u(0),
            e::b(b""),
        ]
        .concat(),
    );
    let mut header = payload.clone();
    header.extend(e::b(&auth_digest));
    let sidecar = PreimageItem {
        seq: 1,
        form: PreimageForm::JournalSidecar,
        subject: TypedId {
            alg: HashAlg::Sha512,
            digest: test_hash(HashAlg::Sha512, &payload).unwrap(),
        },
        payload,
        envelope: Vec::new(),
        packages,
        evidence: Vec::new(),
    };
    let bytes = capsule_bytes(&[row(1, &header)], &[sidecar.encode().unwrap()], 1);
    let capsule = capsule::decode(&bytes).unwrap();
    let warm = ReplayStart::Warm(WarmStart {
        domain: DOMAIN,
        journal: JOURNAL,
        genesis_policy_payload: policy_bytes(0x20),
        genesis_region: b"us-east-1".to_vec(),
        bindings: BTreeMap::new(),
        first_seq: 1,
        native_hash: HashAlg::Sha512,
        prior_header_digest: prior,
        identity_size: 0,
        identity_root: test_hash(HashAlg::Sha512, b"").unwrap(),
        policies: vec![PolicySnapshot {
            repo: None,
            payload: policy,
        }],
    });
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let profiles = ProfileSet::all();
    let mut input = input(&warm, &oracle, &profiles);
    input.required_cover_seq = 1;
    let verified =
        verify_history(&capsule, &input).expect("SHA-512 journal with SHA-384 authDigest");
    assert_eq!(verified.census.journal_sidecars.len(), 1);
}

#[test]
fn at02_withheld_middle_row_is_incomplete() {
    let fixture = fixture();
    let rows = vec![fixture.rows[0].clone(), fixture.rows[2].clone()];
    let bytes = capsule_bytes(&rows, &fixture.preimages, 2);
    let capsule = capsule::decode(&bytes).expect("capsule");
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let error = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .expect_err("withheld row");
    assert_eq!(error.kind, HistoryErrorKind::Incomplete);
    assert_eq!(error.field, "section5.seq");
    assert_eq!(error.seq, Some(1));
}

#[test]
fn at02_occurrence_lookup_returns_only_the_sorted_range() {
    let preimages = (0..32_000u64)
        .flat_map(|seq| {
            [PreimageForm::Evidence, PreimageForm::NonTargetReceipt]
                .into_iter()
                .map(move |form| PreimageItem {
                    seq,
                    form,
                    subject: TypedId {
                        alg: HashAlg::Sha384,
                        digest: vec![(seq % 256) as u8; 48],
                    },
                    payload: Vec::new(),
                    envelope: Vec::new(),
                    packages: Vec::new(),
                    evidence: Vec::new(),
                })
        })
        .collect();
    let dictionary = ProofPreimageDictionary {
        preimages,
        objects: Vec::new(),
    };
    // Exercise a lookup for every row in a near-limit dictionary. Repeated
    // whole-dictionary scans would turn this into billions of comparisons.
    for seq in 0..32_000u64 {
        for form in [PreimageForm::Evidence, PreimageForm::NonTargetReceipt] {
            let found = items_at(&dictionary, seq, form);
            assert_eq!(found.len(), 1);
            assert_eq!((found[0].seq, found[0].form), (seq, form));
        }
    }
    let matches = items_at(&dictionary, 16_000, PreimageForm::Evidence);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].seq, 16_000);
    assert!(items_at(&dictionary, 16_000, PreimageForm::PbClosure).is_empty());
    assert_eq!(
        items_at(&dictionary, 31_999, PreimageForm::NonTargetReceipt).len(),
        1
    );
}

#[test]
fn at02_occurrence_lookup_rejects_ambiguous_required_form() {
    let item = PreimageItem {
        seq: 7,
        form: PreimageForm::JournalSidecar,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x44; 48],
        },
        payload: vec![1],
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    };
    let dictionary = ProofPreimageDictionary {
        preimages: vec![item.clone(), item],
        objects: Vec::new(),
    };
    let error = exactly_one(
        &dictionary,
        7,
        PreimageForm::JournalSidecar,
        "preimage.journal-sidecar",
    )
    .expect_err("multiple records for one occurrence are invalid");
    assert_eq!(error.kind, HistoryErrorKind::InvalidValue);
    assert_eq!(error.field, "preimage.journal-sidecar");
}

#[test]
fn at14_wrong_authorization_key_at_replayed_position_is_refused() {
    let fixture = fixture();
    let capsule = capsule::decode(&fixture.bytes).expect("capsule");
    let oracle = Oracle {
        accept: false,
        ..Oracle::default()
    };
    let error = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .expect_err("unauthorized key");
    assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
    assert_eq!(error.field, "authorization.package");
    assert_eq!(error.seq, Some(1));
}

#[test]
fn at14_warm_replay_requires_exact_old_policy_at_position() {
    let fixture = fixture();
    let rows = fixture.rows[1..].to_vec();
    let bytes = capsule_bytes(&rows, &fixture.preimages, 2);
    let capsule = capsule::decode(&bytes).expect("capsule");
    let warm_start = |payload: Vec<u8>| {
        ReplayStart::Warm(WarmStart {
            domain: DOMAIN,
            journal: JOURNAL,
            genesis_policy_payload: policy_bytes(0x20),
            genesis_region: b"us-east-1".to_vec(),
            bindings: BTreeMap::new(),
            first_seq: 1,
            native_hash: HashAlg::Sha384,
            prior_header_digest: fixture.genesis_digest.clone(),
            identity_size: 0,
            identity_root: h(b""),
            policies: vec![PolicySnapshot {
                repo: None,
                payload,
            }],
        })
    };
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let warm = warm_start(fixture.policy.clone());
    let verified =
        verify_history(&capsule, &input(&warm, &oracle, &ProfileSet::all())).expect("warm replay");
    let ReplayStart::Warm(expected_start) = &warm else {
        unreachable!()
    };
    assert_eq!(verified.warm_start.as_ref(), Some(expected_start));
    assert_eq!(verified.end_start.first_seq, 3);
    assert_ne!(
        verified.end_start.prior_header_digest,
        expected_start.prior_header_digest
    );
    oracle.identity_envelopes.borrow_mut().clear();
    let warm = warm_start(policy_bytes(0x21));
    let error = verify_history(&capsule, &input(&warm, &oracle, &ProfileSet::all()))
        .expect_err("wrong old policy");
    assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
    assert_eq!(error.field, "projection.old-policy");
}

#[test]
fn at02_warm_replay_cannot_skip_required_earlier_sequence() {
    let fixture = fixture();
    let row1 = SuffixRow {
        seq: 1,
        header: fixture.header1.clone(),
        event: pqvcs_server_identity::authority_event::decode(&fixture.header1, &ProfileSet::all())
            .unwrap(),
    };
    let prior = header_digest(&HASHER, HashAlg::Sha384, &row1).unwrap();
    let envelope = fixture
        .preimages
        .iter()
        .map(|raw| PreimageItem::decode(raw).unwrap())
        .find(|item| item.seq == 1 && item.form == PreimageForm::ProjectedEntry)
        .unwrap()
        .envelope;
    let root = identity_root(std::slice::from_ref(&envelope));
    let warm = ReplayStart::Warm(WarmStart {
        domain: DOMAIN,
        journal: JOURNAL,
        genesis_policy_payload: fixture.policy.clone(),
        genesis_region: b"us-east-1".to_vec(),
        bindings: BTreeMap::new(),
        first_seq: 2,
        native_hash: HashAlg::Sha384,
        prior_header_digest: prior,
        identity_size: 1,
        identity_root: root,
        policies: vec![PolicySnapshot {
            repo: None,
            payload: fixture.policy,
        }],
    });
    let bytes = capsule_bytes(&[fixture.rows[2].clone()], &fixture.preimages, 2);
    let capsule = capsule::decode(&bytes).unwrap();
    let oracle = Oracle {
        accept: true,
        identity_envelopes: RefCell::new(vec![envelope]),
        ..Oracle::default()
    };
    let profiles = ProfileSet::all();
    let mut replay = input(&warm, &oracle, &profiles);
    replay.required_cover_seq = 1;
    let error = verify_history(&capsule, &replay).expect_err("required row precedes warm cut");
    assert_eq!(error.kind, HistoryErrorKind::Incomplete);
    assert_eq!(error.field, "section5.required-cover");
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

#[test]
fn at02_cold_first_binding_preserves_template_and_admits_repository_projection() {
    let policy = policy_bytes(0x20);
    let genesis = decoded_row(&genesis_event(&policy));
    let prior = header_digest(&HASHER, HashAlg::Sha384, &genesis).unwrap();
    let repo = [0x81; 16];
    let binding = binding_payload(repo, [0x82; 16], DOMAIN, b"us-east-1", &h(&policy));
    let packages = vec![package()];
    let mut header = prefix(8, 1, &prior);
    header.extend(
        [
            e::b(&JOURNAL),
            e::b(&binding),
            e::b(&h(&encode_package_list(&packages))),
        ]
        .concat(),
    );
    let bound = decoded_row(&header);
    let sidecar = PreimageItem {
        seq: 1,
        form: PreimageForm::JournalSidecar,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: h(&binding),
        },
        payload: binding,
        envelope: vec![],
        packages,
        evidence: vec![],
    };
    let prior = header_digest(&HASHER, HashAlg::Sha384, &bound).unwrap();
    let projection = projection_for(
        2,
        &prior,
        &policy,
        0,
        &h(b""),
        2,
        repo,
        pqvcs_server_identity::delegation_v2::TAG.to_vec(),
    );
    let mut preimages = vec![
        sidecar.encode().unwrap(),
        projection.item.encode().unwrap(),
        projection.closure_item.encode().unwrap(),
    ];
    preimages.sort();
    let bytes = capsule_bytes(
        &[
            row(0, &genesis.header),
            row(1, &header),
            row(2, &projection.header),
        ],
        &preimages,
        2,
    );
    let capsule = capsule::decode(&bytes).unwrap();
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let result = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .unwrap();
    assert_eq!(result.final_policies.get(&Some(repo)), Some(&policy));
}

#[test]
fn at02_binding_uses_immutable_genesis_template_home_and_region() {
    let mut state = cold_state();
    let genesis_policy = state.genesis_policy.payload.clone();
    let mut changed = state.genesis_policy.decoded.clone();
    changed.epoch = 1;
    changed.previous = state.genesis_policy.digest.clone();
    let changed = policy_state(
        changed.encode().unwrap(),
        &ProfileSet::all(),
        &HASHER,
        HashAlg::Sha384,
        None,
    )
    .unwrap();
    state.policies.insert(None, changed);
    let row = decoded_row(&genesis_event(&genesis_policy));
    let oracle = Oracle::default();
    let profiles = ProfileSet::all();
    let input = input(&ReplayStart::Cold, &oracle, &profiles);
    let payload = binding_payload(
        [0x81; 16],
        [0x82; 16],
        DOMAIN,
        b"us-east-1",
        &h(&genesis_policy),
    );
    install_bound_repo_policy(&payload, &row, &mut state, &input).unwrap();
    assert_eq!(
        state.policies.get(&Some([0x81; 16])).unwrap().payload,
        genesis_policy
    );
    for (home, region, template) in [
        ([0x99; 16], b"us-east-1".as_slice(), h(&genesis_policy)),
        (DOMAIN, b"us-west-2".as_slice(), h(&genesis_policy)),
        (
            DOMAIN,
            b"us-east-1".as_slice(),
            state.policies[&None].digest.clone(),
        ),
    ] {
        let payload = binding_payload([0x83; 16], [0x84; 16], home, region, &template);
        let error = install_bound_repo_policy(&payload, &row, &mut state, &input).unwrap_err();
        assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
        assert!(!state.bindings.contains_key(&[0x83; 16]));
    }
}

#[test]
fn at02_rebinding_cannot_reset_policy_or_reuse_target_log() {
    let mut state = cold_state();
    let policy = state.genesis_policy.payload.clone();
    let row = decoded_row(&genesis_event(&policy));
    let oracle = Oracle::default();
    let profiles = ProfileSet::all();
    let input = input(&ReplayStart::Cold, &oracle, &profiles);
    let payload = binding_payload([0x81; 16], [0x82; 16], DOMAIN, b"us-east-1", &h(&policy));
    install_bound_repo_policy(&payload, &row, &mut state, &input).unwrap();
    state.policies.get_mut(&Some([0x81; 16])).unwrap().payload =
        b"updated repository policy".to_vec();
    for (repo, log) in [([0x81; 16], [0x84; 16]), ([0x83; 16], [0x82; 16])] {
        let payload = binding_payload(repo, log, DOMAIN, b"us-east-1", &h(&policy));
        install_bound_repo_policy(&payload, &row, &mut state, &input)
            .expect_err("duplicate binding");
        assert_eq!(state.bindings.len(), 1);
        assert_eq!(
            state.policies[&Some([0x81; 16])].payload,
            b"updated repository policy"
        );
    }
}

#[test]
fn at02_chained_rows_cannot_change_authority_domain() {
    let fixture = fixture();
    let mut header = fixture.header1;
    header[37..53].fill(0x99);
    let bytes = capsule_bytes(
        &[fixture.rows[0].clone(), row(1, &header)],
        &fixture.preimages,
        1,
    );
    let capsule = capsule::decode(&bytes).unwrap();
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let error = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .unwrap_err();
    assert_eq!(error.field, "authority-event.domain");
    assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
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

#[test]
fn at14_sidecar_requires_complete_distinct_approval_quorum() {
    let state = cold_state();
    let profiles = ProfileSet::all();
    let oracle = QuorumOracle;
    let replay = HistoryInput {
        profiles: &profiles,
        hasher: &HASHER,
        authorization: &oracle,
        start: &ReplayStart::Cold,
        required_cover_seq: 1,
    };
    let mut admin = package();
    admin.role = Role::AdminApprove;
    let mut second = admin.clone();
    second.signer = Digest48::from_array([0x34; 48]);
    for (packages, accepted) in [
        (vec![], false),
        (vec![admin.clone()], false),
        (vec![admin.clone(), admin.clone()], false),
        (vec![admin.clone(), second], true),
        (vec![package(), admin], false),
    ] {
        let payload = binding_payload(
            [0x81; 16],
            [0x82; 16],
            DOMAIN,
            b"us-east-1",
            &state.genesis_policy.digest,
        );
        let auth: [u8; 48] = h(&encode_package_list(&packages)).try_into().unwrap();
        let mut header = prefix(8, 1, &h(b"prior"));
        header.extend([e::b(&JOURNAL), e::b(&payload), e::b(&auth)].concat());
        let row = decoded_row(&header);
        let dictionary = ProofPreimageDictionary {
            preimages: vec![PreimageItem {
                seq: 1,
                form: PreimageForm::JournalSidecar,
                subject: TypedId {
                    alg: HashAlg::Sha384,
                    digest: h(&payload),
                },
                payload: payload.clone(),
                envelope: Vec::new(),
                packages,
                evidence: Vec::new(),
            }],
            objects: Vec::new(),
        };
        let result = validate_sidecar(
            &row,
            &payload,
            auth,
            &dictionary,
            &state,
            &replay,
            &mut DependencyCensus::default(),
        );
        if accepted {
            result.expect("two distinct eligible approvals");
        } else {
            assert_eq!(result.unwrap_err().field, "authorization.event");
        }
    }
}

#[test]
fn at14_root_activation_binds_inline_packages_and_requires_root_reducer() {
    use pqvcs_server_identity::authority_event::{RootActivated, RootPackage};
    let state = cold_state();
    let profiles = ProfileSet::all();
    let oracle = NoAppendProof;
    let replay = HistoryInput {
        profiles: &profiles,
        hasher: &HASHER,
        authorization: &oracle,
        start: &ReplayStart::Cold,
        required_cover_seq: 1,
    };
    let old_package = RootPackage {
        alg: b"ML-DSA-87".to_vec(),
        index: Vec::new(),
        sig: vec![1; 8],
    };
    let new_package = RootPackage {
        sig: vec![2; 8],
        ..old_package.clone()
    };
    let commitment = pqvcs_server_identity::root_transition::package_list_bytes(
        &pqvcs_server_identity::root_transition::root_package_bytes(&old_package).unwrap(),
        &pqvcs_server_identity::root_transition::root_package_bytes(&new_package).unwrap(),
    );
    let auth: [u8; 48] = h(&commitment).try_into().unwrap();
    let mut row = decoded_row(&genesis_event(&state.genesis_policy.payload));
    row.seq = 1;
    row.event.seq = 1;
    row.event.event_type = EventType::RootActivated;
    row.event.body = Body::RootActivated(Box::new(RootActivated {
        journal: JOURNAL,
        old_root: [0x60; 48],
        new_alg: b"ML-DSA-87".to_vec(),
        new_key: vec![3; 32],
        new_root: [0x61; 48],
        next_epoch: 1,
        last_witnessed_j: (b"sha384".to_vec(), h(b"witness")),
        region: b"us-east-1".to_vec(),
        old_root_package: old_package,
        new_root_package: new_package,
        auth_digest: auth,
    }));
    let payload = b"exact-root-transition";
    let dictionary = ProofPreimageDictionary {
        preimages: vec![PreimageItem {
            seq: 1,
            form: PreimageForm::JournalSidecar,
            subject: TypedId {
                alg: HashAlg::Sha384,
                digest: h(payload),
            },
            payload: payload.to_vec(),
            envelope: Vec::new(),
            packages: vec![package()],
            evidence: Vec::new(),
        }],
        objects: Vec::new(),
    };
    validate_sidecar_shape(&row, payload, auth, &dictionary, &state, &replay).unwrap();
    let wrong_auth = h(&encode_package_list(&dictionary.preimages[0].packages))
        .try_into()
        .unwrap();
    assert_eq!(
        validate_sidecar_shape(&row, payload, wrong_auth, &dictionary, &state, &replay)
            .unwrap_err()
            .field,
        "journal-sidecar.authDigest"
    );
    assert_eq!(
        validate_sidecar(
            &row,
            payload,
            auth,
            &dictionary,
            &state,
            &replay,
            &mut DependencyCensus::default()
        )
        .unwrap_err()
        .field,
        "authorization.root-activation"
    );
    if let Body::RootActivated(body) = &mut row.event.body {
        body.new_root_package.sig[0] ^= 1;
    }
    assert_eq!(
        validate_sidecar_shape(&row, payload, auth, &dictionary, &state, &replay)
            .unwrap_err()
            .field,
        "journal-sidecar.authDigest"
    );
}

#[test]
fn at14_non_target_receipt_must_match_seal_envelope_and_authenticated_land() {
    let state = cold_state();
    let profiles = ProfileSet::all();
    let oracle = NoAppendProof;
    let replay = HistoryInput {
        profiles: &profiles,
        hasher: &HASHER,
        authorization: &oracle,
        start: &ReplayStart::Cold,
        required_cover_seq: 2,
    };
    let projection = projection_event(1, &h(b"prior"), &state.genesis_policy.payload, &h(b""));
    let envelope = projection.item.envelope.clone();
    let mut row = decoded_row(&projection.header);
    row.seq = 2;
    let mut item = projection.item;
    item.seq = 2;
    item.form = PreimageForm::NonTargetReceipt;
    for fault in 0..3 {
        let mut receipt = item.clone();
        if fault == 0 {
            receipt.payload.push(0xff);
            receipt.subject.digest = h(&receipt.payload);
        } else if fault == 1 {
            receipt.packages[0].sig.push(0xff);
        }
        let dictionary = ProofPreimageDictionary {
            preimages: vec![receipt],
            objects: Vec::new(),
        };
        let error = validate_receipt(
            &row,
            1,
            &envelope,
            &dictionary,
            &state,
            &replay,
            &mut DependencyCensus::default(),
            0,
        )
        .unwrap_err();
        assert_eq!(
            error.field,
            if fault == 2 {
                "non-target-receipt.prefix"
            } else {
                "non-target-receipt.envelope"
            }
        );
    }
}

#[test]
fn at14_primary_signature_binds_actor_raw_signature_and_promotion_signer() {
    let fixture = projection_event(1, &h(b"prior"), &policy_bytes(0x20), &h(b""));
    let row = decoded_row(&fixture.header);
    let Body::Projection(pb) = &row.event.body else {
        panic!("projection")
    };
    let envelope = envelope_v2::decode(&fixture.item.envelope, NativeHash::Sha384).unwrap();
    let spec = projected_carrier::dispatch(
        EventType::IdentityCommitted,
        pqvcs_server_identity::identity_v2::TAG,
    )
    .unwrap();
    check_primary_slot(
        spec,
        &fixture.item,
        &envelope,
        pb,
        &HASHER,
        HashAlg::Sha384,
        1,
    )
    .unwrap();
    let mut wrong_actor = pb.clone();
    wrong_actor.actor = [0x99; 48];
    assert_eq!(
        check_primary_slot(
            spec,
            &fixture.item,
            &envelope,
            &wrong_actor,
            &HASHER,
            HashAlg::Sha384,
            1
        )
        .unwrap_err()
        .field,
        "projection.primary-signer"
    );
    let mut wrong_signature = fixture.item.clone();
    wrong_signature.packages[0].sig.push(1);
    assert_eq!(
        check_primary_slot(
            spec,
            &wrong_signature,
            &envelope,
            pb,
            &HASHER,
            HashAlg::Sha384,
            1
        )
        .unwrap_err()
        .field,
        "projection.signatureHash"
    );
    let mut duplicate = fixture.item.clone();
    duplicate.packages.push(package());
    assert_eq!(
        check_primary_slot(spec, &duplicate, &envelope, pb, &HASHER, HashAlg::Sha384, 1)
            .unwrap_err()
            .field,
        "projection.primary-slot"
    );
    let mut artifact_spec = *spec;
    artifact_spec.slot = PrimarySlot::Role1PlusRole9;
    let mut artifact = fixture.item;
    let mut promotion = package();
    promotion.role = Role::ScopedArtifactPromotion;
    promotion.signer = Digest48::from_array([0x99; 48]);
    artifact.packages.push(promotion);
    assert_eq!(
        check_primary_slot(
            &artifact_spec,
            &artifact,
            &envelope,
            pb,
            &HASHER,
            HashAlg::Sha384,
            1
        )
        .unwrap_err()
        .field,
        "projection.promotion-signer"
    );
    artifact.packages[1].signer = artifact.packages[0].signer;
    check_primary_slot(
        &artifact_spec,
        &artifact,
        &envelope,
        pb,
        &HASHER,
        HashAlg::Sha384,
        1,
    )
    .unwrap();
}

#[test]
fn at02_review_verdict_requires_its_exact_candidate_occurrence() {
    use pqvcs_wire_test_support::rec_codec as rec_e;
    let payload = [
        pqvcs_server_ops::review_verdict::TAG.to_vec(),
        rec_e::sh_strict(),
        rec_e::ctx(0),
        e::id384(0x42),
        e::u(1),
        e::d(0x20),
        e::u(1),
        e::u(1),
        e::u(0),
        e::u(STAMP + 1000),
    ]
    .concat();
    let verdict = pqvcs_server_ops::review_verdict::ReviewVerdict::decode(&payload).unwrap();
    let spec = projected_carrier::dispatch(
        EventType::RepoAccepted,
        pqvcs_server_ops::review_verdict::TAG,
    )
    .unwrap();
    let mut item = PreimageItem {
        seq: 1,
        form: PreimageForm::ProjectedEntry,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: h(&payload),
        },
        payload,
        envelope: Vec::new(),
        packages: vec![package()],
        evidence: Vec::new(),
    };
    let mut dictionary = ProofPreimageDictionary {
        preimages: Vec::new(),
        objects: Vec::new(),
    };
    let mut census = DependencyCensus::default();
    assert_eq!(
        check_projection_evidence(spec, &item, &dictionary, HashAlg::Sha384, &mut census)
            .unwrap_err()
            .field,
        "projection.required-evidence"
    );
    item.evidence.push(TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0x43; 48],
    });
    assert_eq!(
        check_projection_evidence(spec, &item, &dictionary, HashAlg::Sha384, &mut census)
            .unwrap_err()
            .field,
        "projection.required-evidence"
    );
    item.evidence = vec![verdict.candidate.clone()];
    assert_eq!(
        check_projection_evidence(spec, &item, &dictionary, HashAlg::Sha384, &mut census)
            .unwrap_err()
            .field,
        "projection.required-evidence"
    );
    dictionary.preimages.push(PreimageItem {
        seq: 1,
        form: PreimageForm::Evidence,
        subject: verdict.candidate,
        payload: b"signed candidate".to_vec(),
        envelope: Vec::new(),
        packages: vec![package()],
        evidence: Vec::new(),
    });
    check_projection_evidence(spec, &item, &dictionary, HashAlg::Sha384, &mut census).unwrap();
    assert!(census.evidence.contains(&dictionary.preimages[0].key()));
}

#[test]
fn at02_warm_cut_retains_journal_binding_registry_and_policy_scope() {
    let policy = policy_bytes(0x20);
    let mut header = prefix(10, 1, &h(b"prior"));
    header.extend([e::u(0), e::b(b"receipt-envelope")].concat());
    let first = decoded_row(&header);
    let repo = [0x81; 16];
    let warm = WarmStart {
        domain: DOMAIN,
        journal: JOURNAL,
        genesis_policy_payload: policy.clone(),
        genesis_region: b"us-east-1".to_vec(),
        bindings: BTreeMap::from([(repo, [0x82; 16])]),
        first_seq: 1,
        native_hash: HashAlg::Sha384,
        prior_header_digest: h(b"prior"),
        identity_size: 0,
        identity_root: h(b""),
        policies: vec![
            PolicySnapshot {
                repo: None,
                payload: policy.clone(),
            },
            PolicySnapshot {
                repo: Some(repo),
                payload: policy.clone(),
            },
        ],
    };
    let oracle = Oracle::default();
    let profiles = ProfileSet::all();
    let start = ReplayStart::Warm(warm.clone());
    let replay = input(&start, &oracle, &profiles);
    let mut state = initialize_state(&first, &replay).unwrap();
    assert_eq!(state.journal, JOURNAL);
    assert_eq!(state.bindings, warm.bindings);
    let duplicate = binding_payload(repo, [0x83; 16], DOMAIN, b"us-east-1", &h(&policy));
    assert_eq!(
        install_bound_repo_policy(&duplicate, &first, &mut state, &replay)
            .unwrap_err()
            .kind,
        HistoryErrorKind::InvalidValue
    );
    for fault in 0..4 {
        let mut invalid = warm.clone();
        let expected = match fault {
            0 => {
                invalid.policies[1].repo = Some([0x99; 16]);
                "replay-start.policy-scope"
            }
            1 => {
                invalid.policies.pop();
                "replay-start.policy"
            }
            2 => {
                let mut decoded = Policy::decode(&policy).unwrap();
                decoded.domain = [0x99; 16];
                invalid.policies[0].payload = decoded.encode().unwrap();
                "replay-start.policy-scope"
            }
            _ => {
                invalid.bindings.insert([0x83; 16], [0x82; 16]);
                "replay-start.bindings"
            }
        };
        let start = ReplayStart::Warm(invalid);
        assert_eq!(
            initialize_state(&first, &input(&start, &oracle, &profiles))
                .unwrap_err()
                .field,
            expected
        );
    }
}

#[test]
fn at02_cold_genesis_policy_must_match_authority_domain() {
    let mut policy = Policy::decode(&policy_bytes(0x20)).unwrap();
    policy.domain = [0x99; 16];
    let genesis = decoded_row(&genesis_event(&policy.encode().unwrap()));
    let error = initialize_state(
        &genesis,
        &input(&ReplayStart::Cold, &Oracle::default(), &ProfileSet::all()),
    )
    .unwrap_err();
    assert_eq!(error.field, "genesis.policy-scope");
}

#[test]
fn at02_projection_rejects_forged_identity_position_head_scope_and_time() {
    let policy = policy_bytes(0x20);
    let profiles = ProfileSet::all();
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let replay = input(&ReplayStart::Cold, &oracle, &profiles);
    for fault in 0..6 {
        let mut projection = projection_event(1, &h(b"prior"), &policy, &h(b""));
        let mut row = decoded_row(&projection.header);
        let Body::Projection(pb) = &mut row.event.body else {
            panic!("projection")
        };
        let expected = match fault {
            0 => {
                pb.identity_size = 1;
                "projection.identity-position"
            }
            1 => {
                pb.identity_root = h(b"forged root");
                "projection.identity-position"
            }
            2 => {
                pb.repo_index = 1;
                "projection.identity-index"
            }
            3 => {
                pb.new_head = vec![0x99; 48];
                "projection.head-movement"
            }
            4 => {
                pb.repo = [0x81; 16];
                "projection.repo-scope"
            }
            _ => {
                // Change only the envelope timestamp and recompute its PB commitment.
                let offset = pqvcs_server_ops::envelope_v2::TAG.len() + 8 + 3 * 52 + 7;
                projection.item.envelope[offset] ^= 1;
                pb.envelope_digest = h(&projection.item.envelope);
                "projection.envelope-position"
            }
        };
        let dictionary = ProofPreimageDictionary {
            preimages: vec![projection.item, projection.closure_item],
            objects: Vec::new(),
        };
        let mut state = cold_state();
        let Body::Projection(pb) = &row.event.body else {
            panic!("projection")
        };
        let error = validate_projection(
            &row,
            pb,
            &dictionary,
            &mut state,
            &replay,
            &mut DependencyCensus::default(),
        )
        .unwrap_err();
        assert_eq!(error.field, expected);
        assert_eq!(state.identity_size, 0);
        assert_eq!(state.identity_root, h(b""));
    }
}

#[test]
fn at14_stop_evidence_requires_complete_disposition_verification() {
    let fixture = projection_event(1, &h(b"prior"), &policy_bytes(0x20), &h(b""));
    let row = decoded_row(&fixture.header);
    let mut evidence = fixture.item;
    evidence.form = PreimageForm::Evidence;
    let subject = (b"sha384".to_vec(), evidence.subject.digest.clone());
    let dictionary = ProofPreimageDictionary {
        preimages: vec![evidence],
        objects: Vec::new(),
    };
    let error = validate_stop(
        &row,
        &subject,
        &dictionary,
        &cold_state(),
        &input(&ReplayStart::Cold, &Oracle::default(), &ProfileSet::all()),
        &mut DependencyCensus::default(),
    )
    .unwrap_err();
    assert_eq!(error.kind, HistoryErrorKind::NotEnabled);
    assert_eq!(error.field, "stop-disposition.authorization");
}
