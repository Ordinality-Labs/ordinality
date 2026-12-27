use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};

use pqvcs_server_ops_core::policy_receipt::{PolicyReceipt, Provenance, TAG};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: policyreceipt/v1 positive and single-field negatives

fn tuple(result: u64, reason: u64, generation: u64, subject: &[u8], votes: &[Vec<u8>]) -> Vec<u8> {
    [
        e::u(result),
        e::u(reason),
        e::u(generation),
        e::b(subject),
        e::list(votes),
    ]
    .concat()
}
fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("ctx", e::ctx(3)),
        ("request", e::d(5)),
        ("candidate", e::id384(6)),
        ("policy", e::id384(7)),
        ("tuple", tuple(2, 1, 4, &[8; 48], &[e::id384(9)])),
    ])
}
fn fail(kind: RecordErrorKind, offset: usize) -> Result<PolicyReceipt, RecordError> {
    Err(RecordError::new(kind, offset))
}
fn dec(p: &Parts) -> Result<PolicyReceipt, RecordError> {
    PolicyReceipt::decode(&p.bytes())
}

#[test]
fn positive_cases_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 23);
    let receipt = dec(&p).unwrap();
    assert_eq!(receipt.encode().unwrap(), p.bytes());
    assert_eq!(receipt.decision.encode().unwrap(), p.0[5].1);
    // an unused tuple: generation 0, empty subject, no votes
    let allow = p.with("tuple", tuple(1, 0, 0, b"", &[]));
    let r = dec(&allow).unwrap();
    assert_eq!(r.encode().unwrap(), allow.bytes());
    // every result and reason is accepted
    for result in 1..=7 {
        assert!(dec(&p.with("tuple", tuple(result, 11, 0, b"", &[]))).is_ok());
    }
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    let tuple_at = p.at("tuple");
    // tag
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/policyreceipt/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    // CTX repo of 15 bytes: after tag(23) + D + D
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, 23 + 40)
    );
    // request width
    assert_eq!(
        dec(&p.with("request", e::b(&[5; 17]))),
        fail(RecordErrorKind::Malformed, p.at("request"))
    );
    // candidate: unknown algorithm; policy: digest width of the other algorithm
    let bad_alg = [e::b(b"md5"), e::b(&[6; 48])].concat();
    assert_eq!(
        dec(&p.with("candidate", bad_alg)),
        fail(RecordErrorKind::InvalidValue, p.at("candidate") + 4)
    );
    let bad_width = [e::b(b"sha512"), e::b(&[7; 48])].concat();
    assert_eq!(
        dec(&p.with("policy", bad_width)),
        fail(RecordErrorKind::Malformed, p.at("policy") + 10)
    );
    // result and reason out of range, error at the last byte of the U
    for result in [0u64, 8] {
        assert_eq!(
            dec(&p.with("tuple", tuple(result, 0, 0, b"", &[]))),
            fail(RecordErrorKind::InvalidValue, tuple_at + 7)
        );
    }
    assert_eq!(
        dec(&p.with("tuple", tuple(1, 12, 0, b"", &[]))),
        fail(RecordErrorKind::InvalidValue, tuple_at + 15)
    );
    // an unused tuple must have generation 0 and no votes
    assert_eq!(
        dec(&p.with("tuple", tuple(1, 0, 1, b"", &[]))),
        fail(RecordErrorKind::InvalidValue, tuple_at + 23)
    );
    assert_eq!(
        dec(&p.with("tuple", tuple(1, 0, 0, b"", &[e::id384(1)]))),
        fail(RecordErrorKind::InvalidValue, tuple_at + 24 + 4)
    );
    // subject digest of the wrong width
    assert_eq!(
        dec(&p.with("tuple", tuple(2, 1, 4, &[8; 47], &[]))),
        fail(RecordErrorKind::Malformed, tuple_at + 24)
    );
    // votes unsorted, duplicate
    let votes_at = tuple_at + 24 + 4 + 48;
    let item = e::id384(1).len();
    for votes in [
        vec![e::id384(2), e::id384(1)],
        vec![e::id384(1), e::id384(1)],
    ] {
        assert_eq!(
            dec(&p.with("tuple", tuple(2, 1, 4, &[8; 48], &votes))),
            fail(RecordErrorKind::InvalidValue, votes_at + 4 + item)
        );
    }
    // a vote count beyond the input
    let mut huge = tuple(2, 1, 4, &[8; 48], &[]);
    let n = huge.len();
    huge[n - 4..].copy_from_slice(&[0xff; 4]);
    assert_eq!(
        dec(&p.with("tuple", huge)),
        fail(RecordErrorKind::Malformed, votes_at)
    );
    // trailing bytes
    let mut t = p.bytes();
    t.push(0);
    assert_eq!(
        PolicyReceipt::decode(&t),
        fail(RecordErrorKind::TrailingBytes, t.len() - 1)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = PolicyReceipt::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn a_client_supplied_receipt_is_never_admitted() {
    let receipt = dec(&parts()).unwrap();
    assert_eq!(receipt.admit(Provenance::Generated), Ok(()));
    assert_eq!(
        receipt.admit(Provenance::ClientSupplied),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
}
