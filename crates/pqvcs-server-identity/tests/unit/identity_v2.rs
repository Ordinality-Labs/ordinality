use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::{WireError, WireErrorKind};

// Feature: m4-server-core, Property AT-13/AT-C11: identity/v2 strict grammar
//
// Independent field-by-field encoder (pqvcs_wire_test_support::wire); every negative
// changes exactly one field of a valid record and asserts kind and offset.

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_identity::identity_v2::{decode, IdentityKind, IdentityPin, IdentityV2, TAG};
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

const ORG: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

fn pin() -> IdentityPin {
    IdentityPin {
        domain: [0xd0; 16],
        identity_log: [0x1d; 16],
        expected_generation: None,
    }
}

fn typed(alg: &[u8], public: &[u8]) -> Vec<u8> {
    let mut v = e::b(alg);
    v.extend(e::b(public));
    e::b(&v)
}

/// Strict suspend: no new key, atomic apply, no org.
fn suspend() -> Rec {
    Rec(vec![
        ("tag", TAG.to_vec()),
        ("SH", e::sh_strict(0x01)),
        ("domain", e::d(0xd0)),
        ("identityLog", e::d(0x1d)),
        ("account", e::d(0xac)),
        ("lineage", e::d(0x11)),
        ("epoch", e::u(1)),
        ("kind", e::u(4)),
        ("phase", e::u(2)),
        ("generation", e::u(7)),
        ("targetKeyID", e::k(0x22)),
        ("newTypedPK", e::b(b"")),
        ("principalKind", e::u(0)),
        ("purposes", e::u(0)),
        ("notAfterMs", e::u(0)),
        ("requestID", e::b(b"")),
        ("recoveryNewPK", e::b(b"")),
        ("suffix", e::list(&[])),
        ("owningOrgID", vec![0]),
    ])
}

/// Enrollment of a Service key owned by an org.
fn enroll() -> Rec {
    suspend()
        .with("kind", e::u(1))
        .with("newTypedPK", typed(b"ML-DSA-87", &[0x33; 64]))
        .with("principalKind", e::u(2))
        .with("purposes", e::u(1 | 4 | 32))
        .with("notAfterMs", e::u(9_000))
        .with("owningOrgID", [vec![1], ORG.to_vec()].concat())
}

/// A guarded add proposal.
fn add_propose() -> Rec {
    enroll()
        .with("kind", e::u(2))
        .with("phase", e::u(1))
        .with("owningOrgID", vec![0])
}

fn row(lineage: u8, disposition: u64) -> Vec<u8> {
    let mut v = e::d(lineage);
    v.extend(e::k(0x44));
    v.extend(e::u(3));
    v.extend(e::u(disposition));
    v
}

fn clear(issuer: u8) -> Vec<u8> {
    let mut v = e::d(issuer);
    v.extend(e::d(0x55));
    v.extend(e::u(2));
    v
}

fn replacement() -> Rec {
    Rec(vec![
        ("freshLineage", e::d(0x66)),
        ("typedPK", e::b(b"typed-pk")),
        ("principal", e::u(1)),
        ("purposeMask", e::u(1)),
        ("nb", e::u(10)),
        ("na", e::u(20)),
    ])
}

/// Recovery with rows, a replacement and clears.
fn recover() -> Rec {
    let mut fields = suspend()
        .with("kind", e::u(8))
        .with("recoveryNewPK", e::b(b"recovery-pk"))
        .0;
    let at = fields
        .iter()
        .position(|(n, _)| *n == "suffix")
        .expect("suffix");
    fields.splice(
        at..=at,
        vec![
            ("counter", e::u(1)),
            ("currentRecoveryPolicy", e::k(0x77)),
            ("credentialOwner", e::d(0x78)),
            ("rows", e::list(&[row(1, 1), row(2, 2)])),
            ("replacement", e::b(&replacement().bytes())),
            ("clears", e::list(&[clear(1), clear(2)])),
            ("nextNoticePK", e::b(b"notice")),
        ],
    );
    Rec(fields)
}

fn valid() -> Vec<Rec> {
    vec![
        suspend(),
        enroll(),
        add_propose(),
        recover(),
        add_propose()
            .with("phase", e::u(3))
            .with("requestID", e::b(&[0x99; 48])),
        add_propose()
            .with("phase", e::u(2))
            .with("requestID", e::b(&[0x99; 48])),
        suspend().with("kind", e::u(6)).with("phase", e::u(1)),
    ]
}

fn decode_all(rec: &Rec) -> Result<IdentityV2, WireError> {
    decode(&rec.bytes(), &ProfileSet::all(), &pin())
}

fn err(rec: &Rec) -> (WireErrorKind, usize) {
    let e = decode_all(rec).expect_err("must refuse");
    (e.kind, e.offset)
}

const INV: WireErrorKind = WireErrorKind::InvalidValue;

#[test]
fn strict_suspend_fixture_cursor_is_318() {
    let s = suspend();
    assert_eq!(e::sh_strict(1).len(), 96);
    assert_eq!(s.off("owningOrgID"), 318);
    let bytes = s.bytes();
    assert_eq!(bytes.len(), 319);
    let id = decode_all(&s).expect("suspend");
    assert_eq!(id.org_offset, 318);
    assert_eq!(id.owning_org_id, None);
    assert_eq!(id.kind, IdentityKind::Suspend);
    let present = s.with("owningOrgID", [vec![1], ORG.to_vec()].concat());
    assert_eq!(present.bytes().len(), 335);
    assert_eq!(
        decode_all(&present).expect("present").owning_org_id,
        Some(ORG)
    );
}

#[test]
fn positives_decode_every_field() {
    for rec in valid() {
        decode_all(&rec).unwrap_or_else(|e| panic!("{e}"));
    }
    let id = decode_all(&enroll()).expect("enroll");
    assert_eq!(
        id.new_typed_pk,
        Some((b"ML-DSA-87".to_vec(), vec![0x33; 64]))
    );
    assert_eq!(id.principal_kind, 2);
    assert_eq!(id.purposes, 37);
    assert_eq!(id.header.profile, Profile::Strict);
    let r = decode_all(&recover()).expect("recover");
    let suffix = r.recovery.expect("suffix");
    assert_eq!(suffix.rows.len(), 2);
    assert_eq!(suffix.clears.len(), 2);
    assert_eq!(
        suffix.replacement.map(|x| x.fresh_lineage),
        Some([0x66; 16])
    );
    assert_eq!(r.recovery_new_pk, b"recovery-pk");
    assert_eq!(r.org_offset, recover().off("owningOrgID"));
}

#[test]
fn org_suffix_golden_negatives() {
    let s = suspend();
    assert_eq!(err(&s.with("owningOrgID", vec![2])), (INV, 318));
    let short = s.with("owningOrgID", [vec![1], ORG[..15].to_vec()].concat());
    assert_eq!(err(&short), (WireErrorKind::Truncated, 334));
    let junk = s.with("owningOrgID", vec![0, 0xff]);
    assert_eq!(err(&junk), (WireErrorKind::TrailingBytes, 319));
    assert_eq!(
        err(&s.with("owningOrgID", vec![])),
        (WireErrorKind::Truncated, 318)
    );
}

#[test]
fn single_field_negatives() {
    let s = suspend();
    let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
        (
            "domain",
            e::d(0xd1),
            WireErrorKind::ScopeMismatch,
            s.b_at("domain"),
        ),
        (
            "identityLog",
            e::d(0x1e),
            WireErrorKind::ScopeMismatch,
            s.b_at("identityLog"),
        ),
        ("kind", e::u(0), INV, s.u_at("kind")),
        ("kind", e::u(9), INV, s.u_at("kind")),
        ("phase", e::u(1), INV, s.u_at("phase")),
        ("phase", e::u(3), INV, s.u_at("phase")),
        ("phase", e::u(4), INV, s.u_at("phase")),
        (
            "targetKeyID",
            e::b(&[0; 47]),
            WireErrorKind::Malformed,
            s.off("targetKeyID"),
        ),
        ("principalKind", e::u(1), INV, s.u_at("principalKind")),
        ("purposes", e::u(1), INV, s.u_at("purposes")),
        ("notAfterMs", e::u(5), INV, s.u_at("notAfterMs")),
        ("requestID", e::b(&[1; 20]), INV, s.b_at("requestID")),
        ("recoveryNewPK", e::b(b"pk"), INV, s.b_at("recoveryNewPK")),
        ("suffix", e::list(&[e::u(0)]), INV, s.off("suffix")),
    ];
    for (field, value, kind, at) in cases {
        assert_eq!(err(&s.with(field, value)), (kind, at), "field {field}");
    }
}

#[test]
fn new_key_group_negatives() {
    let n = enroll();
    let cases: Vec<(&str, Vec<u8>, usize)> = vec![
        ("newTypedPK", e::b(b""), n.b_at("newTypedPK")),
        ("principalKind", e::u(0), n.u_at("principalKind")),
        ("principalKind", e::u(4), n.u_at("principalKind")),
        ("purposes", e::u(0), n.u_at("purposes")),
        ("purposes", e::u(128), n.u_at("purposes")),
        ("notAfterMs", e::u(0), n.u_at("notAfterMs")),
        ("phase", e::u(1), n.u_at("phase")),
    ];
    for (field, value, at) in cases {
        assert_eq!(err(&n.with(field, value)), (INV, at), "field {field}");
    }
    // Inner typed key: empty algorithm at the nested content byte.
    assert_eq!(
        err(&n.with("newTypedPK", typed(b"", b"pk"))),
        (INV, n.b_at("newTypedPK") + 4)
    );
}

#[test]
fn request_id_by_phase() {
    let p = add_propose();
    assert_eq!(
        err(&p.with("requestID", e::b(&[1; 48]))),
        (INV, p.b_at("requestID"))
    );
    let w = p.with("phase", e::u(3));
    assert_eq!(err(&w), (INV, w.b_at("requestID")));
}

#[test]
fn stale_generation_is_refused() {
    let s = suspend();
    let stale = IdentityPin {
        expected_generation: Some(8),
        ..pin()
    };
    let e = decode(&s.bytes(), &ProfileSet::all(), &stale).expect_err("stale");
    assert_eq!((e.kind, e.offset), (INV, s.u_at("generation")));
    let fresh = IdentityPin {
        expected_generation: Some(7),
        ..pin()
    };
    assert!(decode(&s.bytes(), &ProfileSet::all(), &fresh).is_ok());
}

#[test]
fn recovery_suffix_negatives() {
    let r = recover();
    let rows_at = r.b_at("rows");
    assert_eq!(
        err(&r.with("rows", e::list(&[row(2, 1), row(1, 1)]))),
        (INV, rows_at + 88 + 4)
    );
    assert_eq!(
        err(&r.with("rows", e::list(&[row(1, 1), row(1, 1)]))),
        (INV, rows_at + 88 + 4)
    );
    assert_eq!(
        err(&r.with("rows", e::list(&[row(1, 3)]))),
        (INV, rows_at + 88 - 1)
    );
    let clears_at = r.b_at("clears");
    assert_eq!(
        err(&r.with("clears", e::list(&[clear(2), clear(1)]))),
        (INV, clears_at + 48 + 4)
    );
    let rep = replacement();
    let base = r.b_at("replacement");
    for (field, value) in [
        ("principal", e::u(0)),
        ("purposeMask", e::u(0)),
        ("purposeMask", e::u(256)),
        ("na", e::u(10)),
    ] {
        let bad = r.with("replacement", e::b(&rep.with(field, value).bytes()));
        assert_eq!(
            err(&bad),
            (INV, base + rep.u_at(field)),
            "replacement {field}"
        );
    }
    let bad = r.with("replacement", e::b(&rep.with("typedPK", e::b(b"")).bytes()));
    assert_eq!(err(&bad), (INV, base + rep.b_at("typedPK")));
    let mut rows = e::list(&[row(1, 1)]);
    rows[..4].copy_from_slice(&1000u32.to_be_bytes());
    assert_eq!(
        err(&r.with("rows", rows)),
        (WireErrorKind::Malformed, r.off("rows"))
    );
    // An empty replacement is allowed.
    assert!(decode_all(&r.with("replacement", e::b(b""))).is_ok());
}

#[test]
fn inactive_profile_is_not_enabled() {
    let s = suspend();
    let e =
        decode(&s.bytes(), &ProfileSet::singleton(Profile::Default), &pin()).expect_err("inactive");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::NotEnabled, s.b_at("SH"))
    );
}

#[test]
fn truncation_trailing_and_tag() {
    for rec in valid() {
        let bytes = rec.bytes();
        for len in 0..bytes.len() {
            let e = decode(&bytes[..len], &ProfileSet::all(), &pin()).expect_err("truncated");
            assert!(
                matches!(
                    e.kind,
                    WireErrorKind::Truncated
                        | WireErrorKind::Malformed
                        | WireErrorKind::UnknownRecord
                ),
                "len {len}: {e}"
            );
        }
    }
    let s = suspend().with("tag", b"pqvcs/identity/v1\0".to_vec());
    assert_eq!(err(&s), (WireErrorKind::UnknownRecord, 0));
}
