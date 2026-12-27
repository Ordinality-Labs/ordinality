use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};
use pqvcs_server_ops_core::hold_approval::SignerClass;

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_ops_core::review_verdict::{
    Relation, ReviewContext, ReviewVerdict, MAX_LIFETIME_MS, TAG,
};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: review-verdict/v1 positive and single-field negatives

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("ctx", e::ctx(2)),
        ("candidate", e::id384(6)),
        ("generation", e::u(3)),
        ("account", e::d(20)),
        ("verdict", e::u(1)),
        ("carry", e::u(1)),
        ("involvement", e::u(0)),
        ("expires", e::u(5_000)),
    ])
}
fn fail(kind: RecordErrorKind, offset: usize) -> Result<ReviewVerdict, RecordError> {
    Err(RecordError::new(kind, offset))
}
fn dec(p: &Parts) -> Result<ReviewVerdict, RecordError> {
    ReviewVerdict::decode(&p.bytes())
}
fn cx(active: &ProfileSet) -> ReviewContext<'_> {
    ReviewContext {
        active,
        signer: SignerClass::HumanDevice,
        capability_enabled: true,
        trivial_rebase_enabled: false,
        team_policy: false,
    }
}

#[test]
fn positive_cases_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 24);
    assert_eq!(p.bytes().len(), 330);
    for q in [
        p.clone(),
        p.with("sh", e::sh_default()),
        p.with("verdict", e::u(2)),
        p.with("verdict", e::u(3)),
        p.with("carry", e::u(3)),
        p.with("involvement", e::u(2)),
    ] {
        assert_eq!(dec(&q).unwrap().encode().unwrap(), q.bytes());
    }
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/review-verdict/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    let mut sh = e::sh_strict();
    sh[4] ^= 1;
    assert_eq!(
        dec(&p.with("sh", sh)),
        fail(RecordErrorKind::InvalidValue, 28)
    );
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 3]), e::d(4), e::u(2)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, 120 + 40)
    );
    let bad_alg = [e::b(b"md5"), e::b(&[6; 16])].concat();
    assert_eq!(
        dec(&p.with("candidate", bad_alg)),
        fail(RecordErrorKind::InvalidValue, p.at("candidate") + 4)
    );
    assert_eq!(
        dec(&p.with("account", e::b(&[20; 17]))),
        fail(RecordErrorKind::Malformed, p.at("account"))
    );
    // verdict, carry, involvement outside their sets, at the last byte of the U
    for (name, bad) in [
        ("verdict", 0u64),
        ("verdict", 4),
        ("carry", 0),
        ("carry", 4),
        ("involvement", 3),
    ] {
        assert_eq!(
            dec(&p.with(name, e::u(bad))),
            fail(RecordErrorKind::InvalidValue, p.at(name) + 7),
            "{name}={bad}"
        );
    }
    let mut t = p.bytes();
    t.push(0);
    assert_eq!(
        ReviewVerdict::decode(&t),
        fail(RecordErrorKind::TrailingBytes, 330)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = ReviewVerdict::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn admission_refuses_everything_that_is_not_an_enabled_human_in_an_active_profile() {
    let p = parts();
    let strict = ProfileSet::singleton(Profile::Strict);
    let v = dec(&p).unwrap();
    assert_eq!(v.admit(&cx(&strict)), Ok(()));
    let not_enabled = |at| Err(RecordError::new(RecordErrorKind::NotEnabled, at));
    // capability off, even with every profile active
    assert_eq!(
        v.admit(&ReviewContext {
            capability_enabled: false,
            ..cx(&ProfileSet::all())
        }),
        not_enabled(0)
    );
    // inactive profile
    assert_eq!(
        v.admit(&cx(&ProfileSet::singleton(Profile::Default))),
        not_enabled(28)
    );
    // no agent votes
    for signer in [
        SignerClass::Agent,
        SignerClass::Service,
        SignerClass::ArtifactSigner,
    ] {
        assert_eq!(
            v.admit(&ReviewContext {
                signer,
                ..cx(&strict)
            }),
            not_enabled(0)
        );
    }
    // TRIVIAL_REBASE is off by default
    let rebase = dec(&p.with("carry", e::u(3))).unwrap();
    assert_eq!(rebase.admit(&cx(&strict)), not_enabled(p.at("carry") + 7));
    assert_eq!(
        rebase.admit(&ReviewContext {
            trivial_rebase_enabled: true,
            ..cx(&strict)
        }),
        Ok(())
    );
    // involvement under a team policy; fine otherwise
    let touched = dec(&p.with("involvement", e::u(1))).unwrap();
    let team = ReviewContext {
        team_policy: true,
        ..cx(&strict)
    };
    assert_eq!(touched.admit(&team), not_enabled(p.at("involvement") + 7));
    assert_eq!(touched.admit(&cx(&strict)), Ok(()));
    assert_eq!(v.admit(&team), Ok(()));
}

#[test]
fn expiry_is_capped_at_fourteen_days_after_signing() {
    let p = parts();
    let at = p.at("expires") + 7;
    let v = dec(&p.with("expires", e::u(1_000 + MAX_LIFETIME_MS))).unwrap();
    assert_eq!(v.check_expiry(1_000), Ok(()));
    assert_eq!(
        v.check_expiry(999),
        Err(RecordError::new(RecordErrorKind::InvalidValue, at))
    );
    let far = dec(&p.with("expires", e::u(u64::MAX))).unwrap();
    assert_eq!(far.check_expiry(u64::MAX), Ok(()));
    assert_eq!(
        far.check_expiry(0),
        Err(RecordError::new(RecordErrorKind::InvalidValue, at))
    );
}

#[test]
fn a_verdict_binds_its_generation_and_carries_only_as_far_as_allowed() {
    let p = parts();
    let exact = dec(&p).unwrap();
    let carried = dec(&p.with("carry", e::u(2))).unwrap();
    let rebase = dec(&p.with("carry", e::u(3))).unwrap();
    let gen_last = p.at("generation") + 7;
    let carry_last = p.at("carry") + 7;
    assert_eq!(exact.check_binding(3, Relation::Exact), Ok(()));
    assert_eq!(
        exact.check_binding(4, Relation::Exact),
        Err(RecordError::new(RecordErrorKind::ScopeMismatch, gen_last))
    );
    let beyond = Err(RecordError::new(RecordErrorKind::ScopeMismatch, carry_last));
    assert_eq!(exact.check_binding(3, Relation::NoCodeChange), beyond);
    assert_eq!(exact.check_binding(3, Relation::TrivialRebase), beyond);
    assert_eq!(carried.check_binding(3, Relation::NoCodeChange), Ok(()));
    assert_eq!(carried.check_binding(3, Relation::TrivialRebase), beyond);
    assert_eq!(rebase.check_binding(3, Relation::TrivialRebase), Ok(()));
    for v in [&exact, &carried, &rebase] {
        assert_eq!(v.check_binding(3, Relation::Changed), beyond);
    }
}
