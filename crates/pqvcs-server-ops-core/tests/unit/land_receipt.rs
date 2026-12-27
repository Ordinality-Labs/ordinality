use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::WireErrorKind;
use pqvcs_server_ops_core::envelope_v2::EnvelopeV2;

// Feature: m4-server-core, Property AT-08/AT-13: land-receipt/v1 strict grammar
use pqvcs_server_ops_core::land_receipt::{check_land, decode, ReceiptPin, TAG};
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

fn receipt() -> Rec {
    Rec(vec![
        ("tag", TAG.to_vec()),
        ("SH", e::sh_composite(0x01)),
        ("domain", e::d(0xd0)),
        ("repo", e::d(0xa0)),
        ("journalLog", e::d(0x10)),
        ("repoLog", e::d(0x11)),
        ("seq", e::u(41)),
        ("index", e::u(6)),
        ("entry", e::id384(0x20)),
        ("tree", e::id384(0x21)),
        ("env", e::id384(0x22)),
        ("size", e::u(42)),
        ("root", e::id384(0x23)),
        ("cert", e::k(0x30)),
        ("epoch", e::u(3)),
        ("commitMs", e::u(1_000)),
        ("M", e::u(500)),
        ("tier", e::u(1)),
        ("state", e::u(1)),
    ])
}

fn pin() -> ReceiptPin {
    ReceiptPin {
        domain: [0xd0; 16],
        repo: [0xa0; 16],
        journal_log: [0x10; 16],
        repo_log: [0x11; 16],
    }
}

fn err(rec: &Rec) -> (WireErrorKind, usize) {
    let e = decode(&rec.bytes(), &ProfileSet::all(), &pin()).expect_err("must refuse");
    (e.kind, e.offset)
}

const INV: WireErrorKind = WireErrorKind::InvalidValue;
const SCOPE: WireErrorKind = WireErrorKind::ScopeMismatch;

#[test]
fn positive_decodes_every_field_and_header_is_168_bytes() {
    assert_eq!(e::sh_composite(1).len(), 168);
    let r = decode(&receipt().bytes(), &ProfileSet::all(), &pin()).expect("valid");
    assert_eq!((r.seq, r.index, r.prefix_size, r.epoch), (41, 6, 42, 3));
    assert_eq!(r.entry, (b"sha384".to_vec(), vec![0x20; 48]));
    assert_eq!(r.deadline_ms(), 1_500);
    assert_eq!((r.tier, r.state), (1, 1));
    assert_eq!(r.header.key_ids.len(), 2);
}

#[test]
fn single_field_negatives_report_exact_positions() {
    let r = receipt();
    let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
        ("domain", e::d(0xd1), SCOPE, r.b_at("domain")),
        ("repo", e::d(0xa1), SCOPE, r.b_at("repo")),
        ("journalLog", e::d(0x12), SCOPE, r.b_at("journalLog")),
        ("repoLog", e::d(0x13), SCOPE, r.b_at("repoLog")),
        ("size", e::u(41), INV, r.u_at("size")),
        ("size", e::u(43), INV, r.u_at("size")),
        ("tier", e::u(2), WireErrorKind::NotEnabled, r.u_at("tier")),
        ("tier", e::u(0), INV, r.u_at("tier")),
        ("tier", e::u(3), INV, r.u_at("tier")),
        ("state", e::u(0), INV, r.u_at("state")),
        ("state", e::u(2), INV, r.u_at("state")),
        ("M", e::u(u64::MAX), INV, r.u_at("M")),
        (
            "cert",
            e::b(&[0; 16]),
            WireErrorKind::Malformed,
            r.off("cert"),
        ),
        ("entry", e::b(b"md5"), INV, r.b_at("entry")),
    ];
    for (field, value, kind, at) in cases {
        assert_eq!(err(&r.with(field, value)), (kind, at), "field {field}");
    }
}

#[test]
fn size_check_survives_u64_max_seq() {
    let r = receipt().with("seq", e::u(u64::MAX)).with("size", e::u(0));
    assert_eq!(err(&r), (INV, r.u_at("size")));
}

#[test]
fn inactive_profile_is_not_enabled() {
    let only_strict = ProfileSet::singleton(pqvcs_server_foundation::config::Profile::Strict);
    let e = decode(&receipt().bytes(), &only_strict, &pin()).expect_err("off");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::NotEnabled, receipt().b_at("SH"))
    );
}

#[test]
fn truncation_trailing_and_tag() {
    let bytes = receipt().bytes();
    for len in 0..bytes.len() {
        let e = decode(&bytes[..len], &ProfileSet::all(), &pin()).expect_err("short");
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
    let e = decode(&extra, &ProfileSet::all(), &pin()).expect_err("trailing");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::TrailingBytes, bytes.len())
    );
    let r = receipt().with("tag", b"pqvcs/land-receipt/v2\0".to_vec());
    assert_eq!(err(&r), (WireErrorKind::UnknownRecord, 0));
}

fn land() -> EnvelopeV2 {
    EnvelopeV2 {
        index: 6,
        prev_entry_hash: vec![0; 48],
        entry_id: vec![0x20; 48],
        signature_hash: vec![0x40; 48],
        server_time_ms: 1_000,
        identity_position: 1,
        domain: [0xd0; 16],
        journal: [0x10; 16],
        seq: 41,
        repo: [0xa0; 16],
        merge_record: Vec::new(),
        evidence_ref: vec![1; 48],
        policy_ref: vec![2; 48],
        time_ref: vec![3; 48],
        identity_size: 2,
        identity_root: vec![4; 48],
    }
}

#[test]
fn check_land_binds_scope_entry_and_position() {
    let r = decode(&receipt().bytes(), &ProfileSet::all(), &pin()).expect("valid");
    let hash = vec![0x22; 48];
    assert_eq!(check_land(&r, &land(), &hash), Ok(()));
    let refuse = |l: EnvelopeV2, h: &[u8]| check_land(&r, &l, h).expect_err("refused");
    let mut l = land();
    l.seq = 40;
    assert_eq!(refuse(l, &hash).kind, WireErrorKind::MonotonicityViolation);
    let mut l = land();
    l.index = 5;
    assert_eq!(refuse(l, &hash).kind, WireErrorKind::MonotonicityViolation);
    let mut l = land();
    l.entry_id = vec![0x99; 48];
    assert_eq!(refuse(l, &hash).kind, SCOPE);
    let mut l = land();
    l.repo = [0xa1; 16];
    assert_eq!(refuse(l, &hash).kind, SCOPE);
    assert_eq!(refuse(land(), &[0x55; 48]).kind, SCOPE);
}
