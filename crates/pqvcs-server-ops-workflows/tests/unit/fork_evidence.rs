use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_ops_workflows::fork_evidence::{
    ForkEvidence, ForkKind, NestedHead, NestedLookup, TAG,
};
use pqvcs_wire_test_support::rec_codec as e;

// Feature: m4-server-core, Property AT-13/AT-C11: fork-evidence/v1 positive and single-field negatives

const ORIGIN: &[u8] = b"log.example/ord";

/// Independent encoder: raw concatenation, no production writer.
fn build(sh: Vec<u8>, kind: u64, left: &[u8], right: &[u8]) -> Vec<u8> {
    [
        TAG.to_vec(),
        sh,
        e::d(9),
        e::b(ORIGIN),
        e::u(kind),
        e::b(left),
        e::b(right),
    ]
    .concat()
}

fn good() -> Vec<u8> {
    build(e::sh_strict(), 1, b"head-a", b"head-b")
}

fn err(kind: RecordErrorKind, offset: usize) -> Result<ForkEvidence, RecordError> {
    Err(RecordError::new(kind, offset))
}

// tag 23, SH 96 -> domain 119..139, origin N@139 content@143.
const KIND_AT: usize = 143 + 15; // 158..166
const LEFT_AT: usize = KIND_AT + 8 + 4;

#[test]
fn positive_case_decodes_and_reencodes_byte_for_byte() {
    let bytes = good();
    assert_eq!(TAG.len(), 23);
    let ev = ForkEvidence::decode(&bytes).unwrap();
    assert_eq!(ev.kind, ForkKind::SignedHeads);
    assert_eq!(ev.origin, ORIGIN);
    assert_eq!(ev.encode().unwrap(), bytes);
    let notes = build(e::sh_default(), 2, b"note-a", b"note-b");
    let ev = ForkEvidence::decode(&notes).unwrap();
    assert_eq!(ev.kind, ForkKind::WitnessedNotes);
    assert_eq!(ev.encode().unwrap(), notes);
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let ok = good();
    // tag: another version, another type, wrong case
    for tag in [
        &b"pqvcs/fork-evidence/v2\0"[..],
        b"pqvcs/Fork-evidence/v1\0",
    ] {
        let mut m = ok.clone();
        m[..23].copy_from_slice(tag);
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::UnknownRecord, 0)
        );
    }
    // SH: unknown profile
    let mut m = ok.clone();
    m[27] ^= 1;
    assert_eq!(
        ForkEvidence::decode(&m),
        err(RecordErrorKind::InvalidValue, 27)
    );
    // domain: wrong width
    let mut m = ok.clone();
    m[122] = 15;
    assert_eq!(
        ForkEvidence::decode(&m),
        err(RecordErrorKind::Malformed, 119)
    );
    // origin: empty
    let m = [
        TAG.to_vec(),
        e::sh_strict(),
        e::d(9),
        e::b(b""),
        e::u(1),
        e::b(b"a"),
        e::b(b"b"),
    ]
    .concat();
    assert_eq!(
        ForkEvidence::decode(&m),
        err(RecordErrorKind::InvalidValue, 143)
    );
    // origin: beyond its bound
    let m = [TAG.to_vec(), e::sh_strict(), e::d(9), e::b(&[b'o'; 4097])].concat();
    assert_eq!(
        ForkEvidence::decode(&m),
        err(RecordErrorKind::Malformed, 139)
    );
    // kind: 0 and 3, error at the last byte of the U
    for kind in [0u64, 3] {
        let m = build(e::sh_strict(), kind, b"a", b"b");
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::InvalidValue, KIND_AT + 7)
        );
    }
    // left >= right, and an empty left
    for (l, r) in [(&b"b"[..], &b"a"[..]), (b"a", b"a"), (b"", b"a")] {
        let m = build(e::sh_strict(), 1, l, r);
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::InvalidValue, LEFT_AT)
        );
    }
    // right: length beyond the input
    let mut m = good();
    let right_prefix = m.len() - 6 - 4;
    m[right_prefix + 3] = 200;
    assert_eq!(
        ForkEvidence::decode(&m),
        err(RecordErrorKind::Malformed, right_prefix)
    );
    // trailing byte
    let mut m = good();
    m.push(0);
    assert_eq!(
        ForkEvidence::decode(&m),
        err(RecordErrorKind::TrailingBytes, ok.len())
    );
}

#[test]
fn every_truncation_is_refused_without_a_panic() {
    let ok = good();
    for cut in 0..ok.len() {
        let got = ForkEvidence::decode(&ok[..cut]);
        let e = got.unwrap_err();
        match e.kind {
            RecordErrorKind::Truncated => assert_eq!(e.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(e.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn inactive_profiles_are_never_admitted() {
    let strict = ForkEvidence::decode(&good()).unwrap();
    let default = ForkEvidence::decode(&build(e::sh_default(), 1, b"a", b"b")).unwrap();
    let only_strict = ProfileSet::singleton(Profile::Strict);
    let only_default = ProfileSet::singleton(Profile::Default);
    assert_eq!(strict.admit(&only_strict), Ok(()));
    assert_eq!(default.admit(&only_default), Ok(()));
    assert_eq!(
        strict.admit(&only_default),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 27))
    );
    assert_eq!(
        default.admit(&only_strict),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 27))
    );
}

fn head(origin: &[u8], size: u64, root: &[u8]) -> NestedLookup {
    NestedLookup::Head(NestedHead {
        origin: origin.to_vec(),
        size,
        root: root.to_vec(),
    })
}

fn run(left: NestedLookup, right: NestedLookup) -> Result<(), RecordError> {
    let ev = ForkEvidence::decode(&good()).unwrap();
    ev.check_nested(&mut |item| {
        if item == b"head-a" {
            left.clone()
        } else {
            right.clone()
        }
    })
}

#[test]
fn inconsistent_signed_commitments_are_proof_and_missing_data_is_not() {
    assert_eq!(run(head(ORIGIN, 5, b"r1"), head(ORIGIN, 5, b"r2")), Ok(()));
    // missing consistency data is Incomplete, never a verdict
    let incomplete = Err(RecordError::new(RecordErrorKind::Incomplete, 0));
    assert_eq!(
        run(NestedLookup::Missing, head(ORIGIN, 5, b"r2")),
        incomplete
    );
    assert_eq!(
        run(head(ORIGIN, 5, b"r1"), NestedLookup::Missing),
        incomplete
    );
    let mismatch = |at| Err(RecordError::new(RecordErrorKind::ScopeMismatch, at));
    // an invalid nested item, on either side
    assert_eq!(
        run(NestedLookup::Invalid, head(ORIGIN, 5, b"r2")),
        mismatch(LEFT_AT)
    );
    let right_at = LEFT_AT + 6 + 4;
    assert_eq!(
        run(head(ORIGIN, 5, b"r1"), NestedLookup::Invalid),
        mismatch(right_at)
    );
    // same root is consistent, a different size is not the same cut
    assert_eq!(
        run(head(ORIGIN, 5, b"r1"), head(ORIGIN, 5, b"r1")),
        mismatch(right_at)
    );
    assert_eq!(
        run(head(ORIGIN, 5, b"r1"), head(ORIGIN, 6, b"r2")),
        mismatch(right_at)
    );
    // a different origin on either side
    assert_eq!(
        run(head(b"other", 5, b"r1"), head(ORIGIN, 5, b"r2")),
        mismatch(LEFT_AT)
    );
    assert_eq!(
        run(head(ORIGIN, 5, b"r1"), head(b"other", 5, b"r2")),
        mismatch(right_at)
    );
}
