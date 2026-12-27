use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind, TypedId};
use pqvcs_server_ops_core::policy_receipt::Provenance;

use pqvcs_server_ops_workflows::hold_subject::{HoldSubject, TAG};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: holdsubject/v1 positive and single-field negatives

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("ctx", e::ctx(2)),
        ("request", e::d(5)),
        ("candidate", e::id384(6)),
        ("main", e::id384(7)),
        ("tree", e::id384(8)),
        ("policy", e::id384(9)),
        ("generation", e::u(3)),
        ("reason", e::u(2)),
        ("deadline", e::u(1_000)),
        ("evidence", e::list(&[e::id384(1), e::id384(2)])),
    ])
}
fn fail(kind: RecordErrorKind, offset: usize) -> Result<HoldSubject, RecordError> {
    Err(RecordError::new(kind, offset))
}
fn dec(p: &Parts) -> Result<HoldSubject, RecordError> {
    HoldSubject::decode(&p.bytes())
}

#[test]
fn positive_case_matches_the_design_offsets_and_roundtrips() {
    let p = parts();
    assert_eq!(TAG.len(), 21);
    let offsets: Vec<usize> = [
        "tag",
        "ctx",
        "request",
        "candidate",
        "main",
        "tree",
        "policy",
        "generation",
        "reason",
        "deadline",
        "evidence",
    ]
    .iter()
    .map(|n| p.at(n))
    .collect();
    assert_eq!(
        offsets,
        [0, 21, 109, 129, 191, 253, 315, 377, 385, 393, 401]
    );
    let empty = p.with("evidence", e::list(&[]));
    assert_eq!(empty.bytes().len(), 405);
    for q in [&p, &empty] {
        let subject = dec(q).unwrap();
        assert_eq!(subject.encode().unwrap(), q.bytes());
    }
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/holdsubject/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 17]), e::d(4), e::u(2)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, 61)
    );
    assert_eq!(
        dec(&p.with("request", e::b(&[5; 15]))),
        fail(RecordErrorKind::Malformed, 109)
    );
    // each ID field: an unknown algorithm name and a wrong digest width
    for name in ["candidate", "main", "tree", "policy"] {
        let at = p.at(name);
        let bad_alg = [e::b(b"sha256"), e::b(&[1; 32])].concat();
        assert_eq!(
            dec(&p.with(name, bad_alg)),
            fail(RecordErrorKind::InvalidValue, at + 4),
            "{name}"
        );
        let bad_width = [e::b(b"sha384"), e::b(&[1; 47])].concat();
        assert_eq!(
            dec(&p.with(name, bad_width)),
            fail(RecordErrorKind::Malformed, at + 10),
            "{name}"
        );
    }
    // reason 0 is not a hold; 12 is out of range
    for reason in [0u64, 12] {
        assert_eq!(
            dec(&p.with("reason", e::u(reason))),
            fail(RecordErrorKind::InvalidValue, 385 + 7)
        );
    }
    for reason in 1..=11 {
        assert!(dec(&p.with("reason", e::u(reason))).is_ok());
    }
    // evidence unsorted, duplicate, count beyond the input
    let item = e::id384(1).len();
    for list in [
        vec![e::id384(2), e::id384(1)],
        vec![e::id384(1), e::id384(1)],
    ] {
        assert_eq!(
            dec(&p.with("evidence", e::list(&list))),
            fail(RecordErrorKind::InvalidValue, 401 + 4 + item)
        );
    }
    assert_eq!(
        dec(&p.with("evidence", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, 401)
    );
    let mut t = p.bytes();
    t.push(0);
    assert_eq!(
        HoldSubject::decode(&t),
        fail(RecordErrorKind::TrailingBytes, t.len() - 1)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = HoldSubject::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn a_client_supplied_subject_is_never_admitted() {
    let subject = dec(&parts()).unwrap();
    assert_eq!(subject.admit(Provenance::Generated), Ok(()));
    assert_eq!(
        subject.admit(Provenance::ClientSupplied),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
}

#[test]
fn a_changed_candidate_or_generation_makes_the_subject_invalid() {
    let subject = dec(&parts()).unwrap();
    assert_eq!(subject.check_current(&subject.candidate.clone(), 3), Ok(()));
    let other = TypedId {
        digest: vec![0xee; 48],
        ..subject.candidate.clone()
    };
    assert_eq!(
        subject.check_current(&other, 3),
        Err(RecordError::new(RecordErrorKind::ScopeMismatch, 133))
    );
    assert_eq!(
        subject.check_current(&subject.candidate, 4),
        Err(RecordError::new(RecordErrorKind::ScopeMismatch, 377 + 7))
    );
}
