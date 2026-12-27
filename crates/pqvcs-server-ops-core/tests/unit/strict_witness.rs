use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::WireErrorKind;

// Feature: m4-server-core, Property AT-13/AT-C11: strict-witness/v1 strict grammar
use pqvcs_server_ops_core::strict_witness::{decode, WitnessPin, TAG};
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

const OPS: [([u8; 16], [u8; 48]); 2] = [([0x0a; 16], [0x01; 48]), ([0x0b; 16], [0x02; 48])];

fn pin() -> WitnessPin<'static> {
    WitnessPin {
        domain: [0xd0; 16],
        log: [0x10; 16],
        kind: 1,
        native_hash: b"sha384",
        roster_epoch: 3,
        operators: &OPS,
    }
}

fn stmt() -> Rec {
    Rec(vec![
        ("tag", TAG.to_vec()),
        ("SH", e::sh_strict(0x01)),
        ("operator", e::d(0x0a)),
        ("rosterEpoch", e::u(3)),
        ("domain", e::d(0xd0)),
        ("log", e::d(0x10)),
        ("kind", e::u(1)),
        ("size", e::u(100)),
        ("nativeRoot", e::id384(0x30)),
        ("cutSize", e::u(40)),
        ("cutRoot", e::id384(0x31)),
        ("nativeHeadPayload", e::id384(0x32)),
        ("origin", e::b(b"example.org/pub")),
        ("publicationPosition", e::u(9)),
        ("noteBodyDigest", e::b(&[0x40; 48])),
    ])
}

fn err(rec: &Rec) -> (WireErrorKind, usize) {
    let e = decode(&rec.bytes(), &ProfileSet::all(), &pin()).expect_err("must refuse");
    (e.kind, e.offset)
}

const SCOPE: WireErrorKind = WireErrorKind::ScopeMismatch;
const INV: WireErrorKind = WireErrorKind::InvalidValue;

#[test]
fn positive_decodes_every_field() {
    let w = decode(&stmt().bytes(), &ProfileSet::all(), &pin()).expect("valid");
    assert_eq!(w.header.key_ids, vec![[0x01; 48]]);
    assert_eq!(w.operator, [0x0a; 16]);
    assert_eq!(w.roster_epoch, 3);
    assert_eq!(w.size, 100);
    assert_eq!(w.native_head_payload, (b"sha384".to_vec(), vec![0x32; 48]));
    assert_eq!(w.publication_position, 9);
    // The second operator with its own key.
    let other = stmt()
        .with("SH", e::sh_strict(0x02))
        .with("operator", e::d(0x0b));
    assert!(decode(&other.bytes(), &ProfileSet::all(), &pin()).is_ok());
    assert_eq!(TAG.len(), 24);
}

#[test]
fn composite_header_is_never_a_strict_witness() {
    let r = stmt().with("SH", e::sh_composite(0x01));
    assert_eq!(err(&r), (SCOPE, r.b_at("SH")));
}

#[test]
fn inactive_strict_profile_is_not_enabled() {
    let r = stmt();
    let e =
        decode(&r.bytes(), &ProfileSet::singleton(Profile::Default), &pin()).expect_err("inactive");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::NotEnabled, r.b_at("SH"))
    );
}

#[test]
fn operator_binding_is_independent() {
    let r = stmt();
    assert_eq!(
        err(&r.with("operator", e::d(0x0c))),
        (SCOPE, r.b_at("operator"))
    );
    // Operator B with operator A's key.
    let key_at = r.off("SH") + e::sh_strict(0).len() - 48;
    assert_eq!(err(&r.with("operator", e::d(0x0b))), (SCOPE, key_at));
    assert_eq!(err(&r.with("SH", e::sh_strict(0x09))), (SCOPE, key_at));
}

#[test]
fn single_field_negatives() {
    let r = stmt();
    let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
        ("rosterEpoch", e::u(2), SCOPE, r.u_at("rosterEpoch")),
        ("domain", e::d(0xd1), SCOPE, r.b_at("domain")),
        ("log", e::d(0x11), SCOPE, r.b_at("log")),
        ("kind", e::u(0), INV, r.u_at("kind")),
        ("kind", e::u(5), INV, r.u_at("kind")),
        ("kind", e::u(2), SCOPE, r.u_at("kind")),
        ("origin", e::b(b""), INV, r.b_at("origin")),
        (
            "noteBodyDigest",
            e::b(&[1; 32]),
            INV,
            r.b_at("noteBodyDigest"),
        ),
        (
            "operator",
            e::b(&[0; 17]),
            WireErrorKind::Malformed,
            r.off("operator"),
        ),
    ];
    for (field, value, kind, at) in cases {
        assert_eq!(err(&r.with(field, value)), (kind, at), "field {field}");
    }
    let mut wide = e::b(b"sha512");
    wide.extend(e::b(&[0; 64]));
    assert_eq!(
        err(&r.with("nativeRoot", wide)),
        (SCOPE, r.b_at("nativeRoot"))
    );
    let mut bad = e::b(b"sha1");
    bad.extend(e::b(&[0; 20]));
    assert_eq!(
        err(&r.with("nativeHeadPayload", bad)),
        (INV, r.b_at("nativeHeadPayload"))
    );
}

#[test]
fn truncation_trailing_and_tag() {
    let bytes = stmt().bytes();
    for len in 0..bytes.len() {
        let e = decode(&bytes[..len], &ProfileSet::all(), &pin()).expect_err("truncated");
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
    let r = stmt().with("tag", b"pqvcs/strict-witness/v2\0".to_vec());
    assert_eq!(err(&r), (WireErrorKind::UnknownRecord, 0));
}
