use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_ops_workflows::check_stmt::{
    required_check, CheckStatement, Expected, RequiredCheck, TAG,
};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: checkstmt/v1 positive and single-field negatives

const IDS: [&str; 8] = [
    "candidate",
    "source",
    "base",
    "result",
    "policy",
    "toolchain",
    "deps",
    "plan",
];

fn parts() -> Parts {
    let mut v: Vec<(&'static str, Vec<u8>)> = vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("ctx", e::ctx(2)),
    ];
    for (i, name) in IDS.iter().enumerate() {
        v.push((name, e::id384(u8::try_from(i).unwrap() + 1)));
    }
    v.extend([
        ("runner", e::d(30)),
        ("outcome", e::u(1)),
        ("started", e::u(100)),
        ("ended", e::u(200)),
    ]);
    Parts(v)
}
fn fail(kind: RecordErrorKind, offset: usize) -> Result<CheckStatement, RecordError> {
    Err(RecordError::new(kind, offset))
}
fn dec(p: &Parts) -> Result<CheckStatement, RecordError> {
    CheckStatement::decode(&p.bytes())
}
fn expected_of(s: &CheckStatement) -> Expected {
    s.inputs.clone()
}

#[test]
fn positive_cases_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 19);
    assert_eq!(p.at("candidate"), 203);
    assert_eq!(p.bytes().len(), 743);
    for q in [
        p.clone(),
        p.with("sh", e::sh_default()),
        p.with("outcome", e::u(2)),
        p.with("outcome", e::u(3)),
        p.with("outcome", e::u(4)),
        p.with("ended", e::u(100)),
    ] {
        assert_eq!(dec(&q).unwrap().encode().unwrap(), q.bytes());
    }
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/checkstmt/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    let mut sh = e::sh_strict();
    sh[4] ^= 1;
    assert_eq!(
        dec(&p.with("sh", sh)),
        fail(RecordErrorKind::InvalidValue, 23)
    );
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 5]), e::d(4), e::u(2)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, 115 + 40)
    );
    // every one of the eight inputs: unknown algorithm, wrong digest width
    for name in IDS {
        let at = p.at(name);
        let bad_alg = [e::b(b"sha1"), e::b(&[1; 20])].concat();
        assert_eq!(
            dec(&p.with(name, bad_alg)),
            fail(RecordErrorKind::InvalidValue, at + 4),
            "{name}"
        );
        let bad_width = [e::b(b"sha512"), e::b(&[1; 48])].concat();
        assert_eq!(
            dec(&p.with(name, bad_width)),
            fail(RecordErrorKind::Malformed, at + 10),
            "{name}"
        );
    }
    assert_eq!(
        dec(&p.with("runner", e::b(&[30; 4]))),
        fail(RecordErrorKind::Malformed, p.at("runner"))
    );
    for outcome in [0u64, 5] {
        assert_eq!(
            dec(&p.with("outcome", e::u(outcome))),
            fail(RecordErrorKind::InvalidValue, p.at("outcome") + 7)
        );
    }
    // ended before started
    assert_eq!(
        dec(&p.with("ended", e::u(99))),
        fail(RecordErrorKind::InvalidValue, p.at("ended") + 7)
    );
    let mut t = p.bytes();
    t.push(0);
    assert_eq!(
        CheckStatement::decode(&t),
        fail(RecordErrorKind::TrailingBytes, 743)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = CheckStatement::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn admission_needs_the_capability_an_active_profile_and_the_runner_purpose() {
    let s = dec(&parts()).unwrap();
    let strict = ProfileSet::singleton(Profile::Strict);
    let not_enabled = |at| Err(RecordError::new(RecordErrorKind::NotEnabled, at));
    assert_eq!(s.admit(&strict, true, true), Ok(()));
    assert_eq!(s.admit(&ProfileSet::all(), false, true), not_enabled(0));
    assert_eq!(
        s.admit(&ProfileSet::singleton(Profile::Default), true, true),
        not_enabled(23)
    );
    assert_eq!(s.admit(&strict, true, false), not_enabled(0));
}

#[test]
fn a_result_for_any_other_input_is_stale() {
    let p = parts();
    let s = dec(&p).unwrap();
    let want = expected_of(&s);
    assert_eq!(s.check_fresh(&want), Ok(()));
    let other = |id: &TypedId| TypedId {
        digest: vec![0xee; id.digest.len()],
        ..id.clone()
    };
    type Set = fn(&mut Expected, TypedId);
    let setters: [(&str, Set); 8] = [
        ("candidate", |x, v| x.candidate = v),
        ("source", |x, v| x.source_tree = v),
        ("base", |x, v| x.base_tree = v),
        ("result", |x, v| x.result_tree = v),
        ("policy", |x, v| x.policy = v),
        ("toolchain", |x, v| x.toolchain = v),
        ("deps", |x, v| x.dependencies = v),
        ("plan", |x, v| x.test_plan = v),
    ];
    for (name, set) in setters {
        let mut stale = want.clone();
        set(&mut stale, other(&want.candidate));
        assert_eq!(
            s.check_fresh(&stale),
            Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                p.at(name) + 4
            )),
            "{name}"
        );
    }
}

#[test]
fn the_runner_must_be_enrolled() {
    let p = parts();
    let s = dec(&p).unwrap();
    assert_eq!(s.check_runner(&[[1; 16], [30; 16]]), Ok(()));
    assert_eq!(
        s.check_runner(&[[1; 16]]),
        Err(RecordError::new(
            RecordErrorKind::NotEnabled,
            p.at("runner") + 4
        ))
    );
    assert_eq!(
        s.check_runner(&[]),
        Err(RecordError::new(
            RecordErrorKind::NotEnabled,
            p.at("runner") + 4
        ))
    );
}

#[test]
fn missing_evidence_is_pending_and_only_a_pass_passes() {
    let p = parts();
    assert_eq!(required_check(None), RequiredCheck::Pending);
    for (outcome, want) in [
        (1u64, RequiredCheck::Passed),
        (2, RequiredCheck::Refused),
        (3, RequiredCheck::Refused),
        (4, RequiredCheck::Refused),
    ] {
        let s = dec(&p.with("outcome", e::u(outcome))).unwrap();
        assert_eq!(required_check(Some(&s)), want, "{outcome}");
    }
}
