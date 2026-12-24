use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::{WireError, WireErrorKind};

// Feature: m4-server-core, Property AT-13/AT-C11: approval/v2 strict grammar
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_identity::approval_v2::{
    decode, ApprovalCarrier, ApprovalPin, ApprovalRole, ApprovalV2, Decision, TAG,
};
use pqvcs_wire_test_support::wire as e;

#[derive(Clone)]
struct Rec(Vec<(&'static str, Vec<u8>)>);

impl Rec {
    fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(_, v)| v.clone()).collect()
    }
    fn off(&self, name: &str) -> usize {
        let mut at = 0;
        for (n, v) in &self.0 {
            if *n == name {
                return at;
            }
            at += v.len();
        }
        panic!("no field {name}");
    }
    fn with(&self, name: &str, value: Vec<u8>) -> Rec {
        let mut out = self.clone();
        out.0.iter_mut().find(|(n, _)| *n == name).expect("field").1 = value;
        out
    }
    fn u_at(&self, name: &str) -> usize {
        self.off(name) + 7
    }
    fn b_at(&self, name: &str) -> usize {
        self.off(name) + 4
    }
}

const AUTH: [([u8; 48], ApprovalRole); 3] = [
    ([0x0a; 48], ApprovalRole::OrgAdmin),
    ([0x0b; 48], ApprovalRole::Recovery),
    ([0x0c; 48], ApprovalRole::Notice),
];
const PROPOSAL: [u8; 48] = [0x9a; 48];

fn pin() -> ApprovalPin<'static> {
    ApprovalPin {
        domain: [0xd0; 16],
        identity_log: [0x1d; 16],
        account: [0xac; 16],
        proposal: (b"sha384", &PROPOSAL),
        generation: 7,
        authorizers: &AUTH,
    }
}

fn approve() -> Rec {
    Rec(vec![
        ("tag", TAG.to_vec()),
        ("SH", e::sh_strict(0x0a)),
        ("domain", e::d(0xd0)),
        ("identityLog", e::d(0x1d)),
        ("account", e::d(0xac)),
        ("approver", e::k(0x0a)),
        ("epoch", e::u(2)),
        ("proposal", e::id384(0x9a)),
        ("generation", e::u(7)),
        ("role", e::u(1)),
        ("decision", e::u(1)),
    ])
}

fn notice(decision: u64) -> Rec {
    approve()
        .with("approver", e::k(0x0c))
        .with("role", e::u(4))
        .with("decision", e::u(decision))
}

fn run(rec: &Rec) -> Result<ApprovalV2, WireError> {
    decode(
        &rec.bytes(),
        ApprovalCarrier::IdentityLog,
        &ProfileSet::all(),
        &pin(),
    )
}

fn err(rec: &Rec) -> (WireErrorKind, usize) {
    let e = run(rec).expect_err("must refuse");
    (e.kind, e.offset)
}

const SCOPE: WireErrorKind = WireErrorKind::ScopeMismatch;
const INV: WireErrorKind = WireErrorKind::InvalidValue;

#[test]
fn positives_decode_every_field() {
    let a = run(&approve()).expect("approve");
    assert_eq!(a.role, ApprovalRole::OrgAdmin);
    assert_eq!(a.decision, Decision::Approve);
    assert_eq!(a.proposal, (b"sha384".to_vec(), PROPOSAL.to_vec()));
    assert_eq!(a.generation, 7);
    let cancel = approve()
        .with("approver", e::k(0x0b))
        .with("role", e::u(3))
        .with("decision", e::u(2));
    assert_eq!(run(&cancel).expect("cancel").decision, Decision::Cancel);
    assert_eq!(
        run(&notice(3)).expect("delivered").decision,
        Decision::Delivered
    );
    assert_eq!(
        run(&notice(4)).expect("release").decision,
        Decision::OwnerRelease
    );
    assert_eq!(TAG.len(), 18);
}

#[test]
fn repo_review_carrier_is_not_enabled() {
    let e = decode(
        &approve().bytes(),
        ApprovalCarrier::RepoReview,
        &ProfileSet::all(),
        &pin(),
    )
    .expect_err("repo review");
    assert_eq!((e.kind, e.offset), (WireErrorKind::NotEnabled, 0));
}

#[test]
fn inactive_profile_is_not_enabled() {
    let r = approve();
    let e = decode(
        &r.bytes(),
        ApprovalCarrier::IdentityLog,
        &ProfileSet::singleton(Profile::Default),
        &pin(),
    )
    .expect_err("inactive");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::NotEnabled, r.b_at("SH"))
    );
}

#[test]
fn replay_across_targets_is_refused() {
    let r = approve();
    let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
        ("domain", e::d(0xd1), SCOPE, r.b_at("domain")),
        ("identityLog", e::d(0x1e), SCOPE, r.b_at("identityLog")),
        ("account", e::d(0xad), SCOPE, r.b_at("account")),
        ("approver", e::k(0x0d), SCOPE, r.b_at("approver")),
        ("proposal", e::id384(0x9b), SCOPE, r.b_at("proposal")),
        ("generation", e::u(6), INV, r.u_at("generation")),
        ("generation", e::u(8), INV, r.u_at("generation")),
        ("role", e::u(3), SCOPE, r.u_at("role")),
    ];
    for (field, value, kind, at) in cases {
        assert_eq!(err(&r.with(field, value)), (kind, at), "field {field}");
    }
    let mut wide = e::b(b"sha512");
    wide.extend(e::b(&[0x9a; 64]));
    assert_eq!(err(&r.with("proposal", wide)), (SCOPE, r.b_at("proposal")));
}

#[test]
fn closed_sets_and_notice_never_votes() {
    let r = approve();
    for role in [0, 5] {
        assert_eq!(err(&r.with("role", e::u(role))), (INV, r.u_at("role")));
    }
    for decision in [0, 5] {
        assert_eq!(
            err(&r.with("decision", e::u(decision))),
            (INV, r.u_at("decision"))
        );
    }
    // An admin cannot file a notice receipt or an owner release.
    for decision in [3, 4] {
        assert_eq!(
            err(&r.with("decision", e::u(decision))),
            (INV, r.u_at("decision"))
        );
    }
    // A notice credential cannot vote.
    for decision in [1, 2] {
        let n = notice(decision);
        assert_eq!(err(&n), (INV, n.u_at("decision")));
    }
}

#[test]
fn grammar_negatives() {
    let r = approve();
    assert_eq!(
        err(&r.with("approver", e::b(&[0; 16]))),
        (WireErrorKind::Malformed, r.off("approver"))
    );
    let mut bad = e::b(b"sha256");
    bad.extend(e::b(&[0; 32]));
    assert_eq!(err(&r.with("proposal", bad)), (INV, r.b_at("proposal")));
    let bytes = r.bytes();
    for len in 0..bytes.len() {
        let e = decode(
            &bytes[..len],
            ApprovalCarrier::IdentityLog,
            &ProfileSet::all(),
            &pin(),
        )
        .expect_err("truncated");
        assert!(
            matches!(
                e.kind,
                WireErrorKind::Truncated | WireErrorKind::Malformed | WireErrorKind::UnknownRecord
            ),
            "len {len}: {e}"
        );
    }
    let mut extra = bytes.clone();
    extra.push(0);
    let e = decode(
        &extra,
        ApprovalCarrier::IdentityLog,
        &ProfileSet::all(),
        &pin(),
    )
    .expect_err("trailing");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::TrailingBytes, bytes.len())
    );
    let v1 = r.with("tag", b"pqvcs/approval/v1\0".to_vec());
    assert_eq!(err(&v1), (WireErrorKind::UnknownRecord, 0));
}
