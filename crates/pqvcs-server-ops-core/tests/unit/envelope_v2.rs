use pqvcs_server_foundation::wire::WireErrorKind;

// Feature: m4-server-core, Property AT-13/AT-C11: envelope/v2 strict grammar
use pqvcs_server_ops_core::envelope_v2::{
    check_receipt, decode, NativeHash, MAX_ENVELOPE_BYTES, MERGE_RECORD_TAG, TAG,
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
    fn b_at(&self, name: &str) -> usize {
        self.off(name) + 4
    }
}

fn merge_record() -> Vec<u8> {
    let mut v = MERGE_RECORD_TAG.to_vec();
    v.extend(e::b(b"engine"));
    v
}

fn env(w: usize, index: u64, merge: Vec<u8>) -> Rec {
    let prev = if index == 0 {
        vec![0; w]
    } else {
        vec![0x01; w]
    };
    Rec(vec![
        ("tag", TAG.to_vec()),
        ("index", e::u(index)),
        ("prevEntryHash", e::b(&prev)),
        ("entryID", e::b(&vec![0x02; w])),
        ("signatureHash", e::b(&vec![0x03; w])),
        ("serverTimeMs", e::u(1_700_000_000_000)),
        ("identityPosition", e::u(4)),
        ("m1Reserved", e::b(b"")),
        ("domain", e::d(0xd0)),
        ("journal", e::d(0x10)),
        ("seq", e::u(9)),
        ("repo", e::d(0x20)),
        ("mergeRecord", e::b(&merge)),
        ("evidenceRef", e::b(&vec![0x05; w])),
        ("policyRef", e::b(&vec![0x06; w])),
        ("timeRef", e::b(&vec![0x07; w])),
        ("identitySize", e::u(5)),
        ("identityRoot", e::b(&vec![0x08; w])),
    ])
}

fn valid() -> Vec<(Rec, NativeHash)> {
    vec![
        (env(48, 3, vec![]), NativeHash::Sha384),
        (env(48, 0, vec![]), NativeHash::Sha384),
        (env(48, 3, merge_record()), NativeHash::Sha384),
        (env(64, 3, merge_record()), NativeHash::Sha512),
        (
            env(48, 3, vec![]).with("signatureHash", e::b(b"")),
            NativeHash::Sha384,
        ),
    ]
}

fn err(rec: &Rec, h: NativeHash) -> (WireErrorKind, usize) {
    let e = decode(&rec.bytes(), h).expect_err("must refuse");
    (e.kind, e.offset)
}

const INV: WireErrorKind = WireErrorKind::InvalidValue;

#[test]
fn positive_decodes_every_field() {
    let env = decode(&env(48, 3, merge_record()).bytes(), NativeHash::Sha384).expect("valid");
    assert_eq!(env.index, 3);
    assert_eq!(env.entry_id, vec![0x02; 48]);
    assert_eq!(env.signature_hash, vec![0x03; 48]);
    assert_eq!(env.domain, [0xd0; 16]);
    assert_eq!(env.seq, 9);
    assert_eq!(env.merge_record, merge_record());
    assert_eq!(env.identity_root, vec![0x08; 48]);
    assert!(!env.is_generated());
    for (rec, h) in valid() {
        decode(&rec.bytes(), h).expect("valid variant");
    }
}

#[test]
fn fixed_offsets_match_the_table() {
    let r = env(48, 3, vec![]);
    assert_eq!(TAG.len(), 18);
    assert_eq!(r.off("index"), 18);
    assert_eq!(r.off("prevEntryHash"), 26);
}

#[test]
fn single_field_negatives() {
    let r = env(48, 3, vec![]);
    let h = NativeHash::Sha384;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("prevEntryHash", e::b(&[1; 64])),
        ("entryID", e::b(&[1; 47])),
        ("signatureHash", e::b(&[1; 32])),
        ("m1Reserved", e::b(b"legacy-merge")),
        ("mergeRecord", e::b(&[0x44; 48])),
        ("mergeRecord", e::b(MERGE_RECORD_TAG)),
        ("mergeRecord", e::b(b"pqvcs/merge-record/v2\0xx")),
        ("evidenceRef", e::b(b"")),
        ("policyRef", e::b(&[1; 64])),
        ("timeRef", e::b(&[1; 1])),
        ("identityRoot", e::b(&[1; 49])),
    ];
    for (field, value) in cases {
        assert_eq!(
            err(&r.with(field, value), h),
            (INV, r.b_at(field)),
            "field {field}"
        );
    }
}

#[test]
fn index_zero_needs_zero_prev() {
    let r = env(48, 0, vec![]).with("prevEntryHash", e::b(&[1; 48]));
    assert_eq!(err(&r, NativeHash::Sha384), (INV, r.b_at("prevEntryHash")));
}

#[test]
fn width_follows_the_pinned_hash() {
    let r = env(64, 3, vec![]);
    assert_eq!(err(&r, NativeHash::Sha384), (INV, r.b_at("prevEntryHash")));
    let r = env(48, 3, vec![]);
    assert_eq!(err(&r, NativeHash::Sha512), (INV, r.b_at("prevEntryHash")));
}

#[test]
fn domain_width_is_malformed_at_prefix() {
    let r = env(48, 3, vec![]).with("domain", e::b(&[0; 15]));
    assert_eq!(
        err(&r, NativeHash::Sha384),
        (WireErrorKind::Malformed, r.off("domain"))
    );
}

#[test]
fn truncation_trailing_tag_and_cap() {
    for (rec, h) in valid() {
        let bytes = rec.bytes();
        for len in 0..bytes.len() {
            let e = decode(&bytes[..len], h).expect_err("truncated");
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
        let mut extra = bytes.clone();
        extra.push(0);
        let e = decode(&extra, h).expect_err("trailing");
        assert_eq!(
            (e.kind, e.offset),
            (WireErrorKind::TrailingBytes, bytes.len())
        );
    }
    let r = env(48, 3, vec![]).with("tag", b"pqvcs/envelope/v1\0".to_vec());
    assert_eq!(
        err(&r, NativeHash::Sha384),
        (WireErrorKind::UnknownRecord, 0)
    );
    let mut big = env(48, 3, vec![]).bytes();
    big.resize(MAX_ENVELOPE_BYTES + 1, 0);
    let e = decode(&big, NativeHash::Sha384).expect_err("cap");
    assert_eq!((e.kind, e.offset), (WireErrorKind::Malformed, 0));
}

#[test]
fn length_overrun_is_malformed_at_prefix() {
    let r = env(48, 3, vec![]);
    let mut len = e::b(&[0; 48]);
    len[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    let bad = r.with("entryID", len);
    assert_eq!(
        err(&bad, NativeHash::Sha384),
        (WireErrorKind::Malformed, r.off("entryID"))
    );
}

#[test]
fn receipt_shape() {
    let h = NativeHash::Sha384;
    let land = decode(&env(48, 3, merge_record()).bytes(), h).expect("land");
    let land_hash = vec![0x99; 48];
    let good = env(48, 4, vec![])
        .with("prevEntryHash", e::b(&land_hash))
        .with("seq", e::u(10));
    let receipt = decode(&good.bytes(), h).expect("receipt");
    assert_eq!(check_receipt(&land, &receipt, &land_hash), Ok(()));
    let cases: Vec<(&str, Vec<u8>, WireErrorKind)> = vec![
        ("index", e::u(5), WireErrorKind::MonotonicityViolation),
        ("seq", e::u(9), WireErrorKind::MonotonicityViolation),
        (
            "prevEntryHash",
            e::b(&[0x98; 48]),
            WireErrorKind::ScopeMismatch,
        ),
        ("domain", e::d(0xd1), WireErrorKind::ScopeMismatch),
        ("journal", e::d(0x11), WireErrorKind::ScopeMismatch),
        ("repo", e::d(0x21), WireErrorKind::ScopeMismatch),
        (
            "mergeRecord",
            e::b(&merge_record()),
            WireErrorKind::InvalidValue,
        ),
        (
            "evidenceRef",
            e::b(&[0x55; 48]),
            WireErrorKind::ScopeMismatch,
        ),
        ("policyRef", e::b(&[0x55; 48]), WireErrorKind::ScopeMismatch),
        ("timeRef", e::b(&[0x55; 48]), WireErrorKind::ScopeMismatch),
    ];
    for (field, value, kind) in cases {
        let bad = decode(&good.with(field, value).bytes(), h).expect("decodes");
        let e = check_receipt(&land, &bad, &land_hash).expect_err("refuse");
        assert_eq!((e.kind, e.field), (kind, field));
    }
}
