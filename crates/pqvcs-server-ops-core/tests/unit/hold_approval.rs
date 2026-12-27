use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_ops_core::hold_approval::{HoldApproval, SignerClass, TAG};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: holdapproval/v1 positive and single-field negatives

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("ctx", e::ctx(2)),
        ("subject", e::id384(6)),
        ("generation", e::u(3)),
        ("account", e::d(20)),
        ("vote", e::u(1)),
    ])
}
fn fail(kind: RecordErrorKind, offset: usize) -> Result<HoldApproval, RecordError> {
    Err(RecordError::new(kind, offset))
}
fn dec(p: &Parts) -> Result<HoldApproval, RecordError> {
    HoldApproval::decode(&p.bytes())
}

#[test]
fn positive_case_matches_the_design_offsets_and_roundtrips() {
    let p = parts();
    assert_eq!(TAG.len(), 22);
    let offsets: Vec<usize> = [
        "tag",
        "sh",
        "ctx",
        "subject",
        "generation",
        "account",
        "vote",
    ]
    .iter()
    .map(|n| p.at(n))
    .collect();
    assert_eq!(offsets, [0, 22, 118, 206, 268, 276, 296]);
    assert_eq!(p.bytes().len(), 304);
    for vote in 1..=3 {
        let q = p.with("vote", e::u(vote));
        assert_eq!(dec(&q).unwrap().encode().unwrap(), q.bytes());
    }
    let default = p.with("sh", e::sh_default());
    assert_eq!(dec(&default).unwrap().encode().unwrap(), default.bytes());
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/holdapproval/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    // SH: unknown profile
    let mut sh = e::sh_strict();
    sh[4] ^= 1;
    assert_eq!(
        dec(&p.with("sh", sh)),
        fail(RecordErrorKind::InvalidValue, 26)
    );
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 1]), e::d(4), e::u(2)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, 158)
    );
    let bad_alg = [e::b(b"sha1"), e::b(&[6; 20])].concat();
    assert_eq!(
        dec(&p.with("subject", bad_alg)),
        fail(RecordErrorKind::InvalidValue, 210)
    );
    let bad_width = [e::b(b"sha384"), e::b(&[6; 64])].concat();
    assert_eq!(
        dec(&p.with("subject", bad_width)),
        fail(RecordErrorKind::Malformed, 216)
    );
    assert_eq!(
        dec(&p.with("account", e::b(&[20; 8]))),
        fail(RecordErrorKind::Malformed, 276)
    );
    for vote in [0u64, 4] {
        assert_eq!(
            dec(&p.with("vote", e::u(vote))),
            fail(RecordErrorKind::InvalidValue, 296 + 7)
        );
    }
    let mut t = p.bytes();
    t.push(0);
    assert_eq!(
        HoldApproval::decode(&t),
        fail(RecordErrorKind::TrailingBytes, 304)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = HoldApproval::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn only_a_human_device_in_an_active_profile_is_admitted() {
    let vote = dec(&parts()).unwrap();
    let strict = ProfileSet::singleton(Profile::Strict);
    assert_eq!(vote.admit(&strict, SignerClass::HumanDevice), Ok(()));
    for signer in [
        SignerClass::Agent,
        SignerClass::Service,
        SignerClass::ArtifactSigner,
    ] {
        assert_eq!(
            vote.admit(&strict, signer),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
    }
    assert_eq!(
        vote.admit(
            &ProfileSet::singleton(Profile::Default),
            SignerClass::HumanDevice
        ),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 26))
    );
}

#[test]
fn wrong_generation_and_ineligible_accounts_fail() {
    let vote = dec(&parts()).unwrap();
    assert_eq!(vote.check_generation(3), Ok(()));
    for open in [2u64, 4] {
        assert_eq!(
            vote.check_generation(open),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 268 + 7))
        );
    }
    assert_eq!(vote.check_eligible(&[[1; 16], [2; 16]]), Ok(()));
    // the proposer, the subject's account or a delegator is excluded
    assert_eq!(
        vote.check_eligible(&[[1; 16], [20; 16]]),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 280))
    );
}
