use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_ops_core::release_manifest::{
    ReleaseEvidence, ReleaseManifest, RootSignatureFacts, RELEASE_ROOT_PURPOSE, TAG,
};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: release-manifest/v1 positive and single-field negatives

fn artifact(name: &[u8], fill: u8) -> Vec<u8> {
    [e::b(name), e::id384(fill)].concat()
}
fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("ctx", e::ctx(2)),
        ("channel", e::b(b"stable")),
        ("seq", e::u(1)),
        ("previous", e::b(b"")),
        ("repo", e::d(5)),
        ("revision", e::id384(6)),
        ("tag_entry", e::b(b"")),
        ("evidence", e::list(&[e::id384(1), e::id384(2)])),
        (
            "artifacts",
            e::list(&[artifact(b"a.tar", 1), artifact(b"b.tar", 2)]),
        ),
    ])
}
fn second() -> Parts {
    parts()
        .with("seq", e::u(2))
        .with("previous", e::b(&e::id384(9)))
        .with("tag_entry", e::b(&e::id384(4)))
}
fn fail(kind: RecordErrorKind, offset: usize) -> Result<ReleaseManifest, RecordError> {
    Err(RecordError::new(kind, offset))
}
fn dec(p: &Parts) -> Result<ReleaseManifest, RecordError> {
    ReleaseManifest::decode(&p.bytes())
}

#[test]
fn positive_cases_roundtrip() {
    assert_eq!(TAG.len(), 26);
    for p in [parts(), second(), parts().with("sh", e::sh_default())] {
        let m = dec(&p).unwrap();
        assert_eq!(m.encode().unwrap(), p.bytes());
    }
    let m = dec(&second()).unwrap();
    assert!(m.previous.is_some() && m.tag_entry.is_some());
    assert_eq!(m.artifact_names().len(), 2);
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/release-manifest/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    let mut sh = e::sh_strict();
    sh[4] ^= 1;
    assert_eq!(
        dec(&p.with("sh", sh)),
        fail(RecordErrorKind::InvalidValue, 30)
    );
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 2]), e::d(4), e::u(2)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, 122 + 40)
    );
    // channel grammar, at the first content byte
    let at = p.at("channel") + 4;
    for bad in [&b""[..], b"Stable", b"a b", b"a/b", b".."] {
        assert_eq!(
            dec(&p.with("channel", e::b(bad))),
            fail(RecordErrorKind::InvalidValue, at),
            "{bad:?}"
        );
    }
    assert_eq!(
        dec(&p.with("channel", e::b(&[b'a'; 65]))),
        fail(RecordErrorKind::Malformed, at - 4)
    );
    assert!(dec(&p.with("channel", e::b(&[b'a'; 64]))).is_ok());
    // sequence 0
    assert_eq!(
        dec(&p.with("seq", e::u(0))),
        fail(RecordErrorKind::InvalidValue, p.at("seq") + 7)
    );
    // previous: present at sequence 1, absent after it
    let prev_at = p.at("previous") + 4;
    assert_eq!(
        dec(&p.with("previous", e::b(&e::id384(9)))),
        fail(RecordErrorKind::InvalidValue, prev_at)
    );
    assert_eq!(
        dec(&p.with("seq", e::u(2))),
        fail(RecordErrorKind::InvalidValue, prev_at)
    );
    // previous that is not exactly one ID
    let bad_prev = e::b(&[e::b(b"sha1"), e::b(&[0; 20])].concat());
    assert_eq!(
        dec(&second().with("previous", bad_prev)),
        fail(RecordErrorKind::InvalidValue, prev_at + 4)
    );
    let trailing = e::b(&[e::id384(9), vec![0]].concat());
    assert_eq!(
        dec(&second().with("previous", trailing)),
        fail(RecordErrorKind::TrailingBytes, prev_at + e::id384(9).len())
    );
    // repo width, revision algorithm, tag entry
    assert_eq!(
        dec(&p.with("repo", e::b(&[5; 9]))),
        fail(RecordErrorKind::Malformed, p.at("repo"))
    );
    let bad_alg = [e::b(b"sha385"), e::b(&[6; 48])].concat();
    assert_eq!(
        dec(&p.with("revision", bad_alg)),
        fail(RecordErrorKind::InvalidValue, p.at("revision") + 4)
    );
    let bad_tag = e::b(&[e::b(b"sha384"), e::b(&[4; 47])].concat());
    assert_eq!(
        dec(&p.with("tag_entry", bad_tag)),
        fail(RecordErrorKind::Malformed, p.at("tag_entry") + 4 + 10)
    );
    // evidence unsorted
    let item = e::id384(1).len();
    assert_eq!(
        dec(&p.with("evidence", e::list(&[e::id384(2), e::id384(1)]))),
        fail(RecordErrorKind::InvalidValue, p.at("evidence") + 4 + item)
    );
    // artifacts: unsorted, duplicate, bad name, empty name
    let a_at = p.at("artifacts") + 4;
    let first = artifact(b"b.tar", 2).len();
    for list in [
        vec![artifact(b"b.tar", 2), artifact(b"a.tar", 1)],
        vec![artifact(b"a.tar", 1), artifact(b"a.tar", 2)],
    ] {
        assert_eq!(
            dec(&p.with("artifacts", e::list(&list))),
            fail(RecordErrorKind::InvalidValue, a_at + first)
        );
    }
    for bad in [&b""[..], b"a/b", b"a b", b"."] {
        assert_eq!(
            dec(&p.with("artifacts", e::list(&[artifact(bad, 1)]))),
            fail(RecordErrorKind::InvalidValue, a_at + 4),
            "{bad:?}"
        );
    }
    let mut t = p.bytes();
    t.push(0);
    assert_eq!(
        ReleaseManifest::decode(&t),
        fail(RecordErrorKind::TrailingBytes, t.len() - 1)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    for p in [parts(), second()] {
        let ok = p.bytes();
        for cut in 0..ok.len() {
            let err = ReleaseManifest::decode(&ok[..cut]).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }
}

#[test]
fn admission_is_off_until_the_capability_is_enabled_and_never_for_inactive_profiles() {
    let m = dec(&parts()).unwrap();
    let strict = ProfileSet::singleton(Profile::Strict);
    assert_eq!(
        m.admit(&strict, false),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
    assert_eq!(
        m.admit(&ProfileSet::all(), false),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
    assert_eq!(m.admit(&strict, true), Ok(()));
    assert_eq!(
        m.admit(&ProfileSet::singleton(Profile::Default), true),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 30))
    );
}

#[test]
fn channel_must_advance_by_exactly_one_from_a_related_predecessor() {
    let first = dec(&parts()).unwrap();
    let first_id = TypedId {
        alg: pqvcs_server_foundation::rec_codec::HashAlg::Sha384,
        digest: vec![9; 48],
    };
    let next = dec(&second()).unwrap();
    assert_eq!(first.check_successor(None), Ok(()));
    assert_eq!(next.check_successor(Some((&first, &first_id))), Ok(()));
    let seq_last = parts().at("seq") + 7;
    // no release yet, but this is sequence 2
    assert_eq!(
        next.check_successor(None),
        Err(RecordError::new(
            RecordErrorKind::MonotonicityViolation,
            seq_last
        ))
    );
    // the predecessor is already at this sequence (repeat), ahead of it (rollback), or two behind (gap)
    for seq in [2u64, 3, 0] {
        let mut stale = first.clone();
        stale.channel_seq = seq;
        assert_eq!(
            next.check_successor(Some((&stale, &first_id))),
            Err(RecordError::new(
                RecordErrorKind::MonotonicityViolation,
                seq_last
            )),
            "{seq}"
        );
    }
    // a predecessor from another channel, and an unrelated predecessor
    let mut other = first.clone();
    other.channel = b"beta".to_vec();
    assert_eq!(
        next.check_successor(Some((&other, &first_id))),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            parts().at("channel") + 4
        ))
    );
    let unrelated = TypedId {
        digest: vec![8; 48],
        ..first_id.clone()
    };
    assert_eq!(
        next.check_successor(Some((&first, &unrelated))),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            parts().at("previous") + 4
        ))
    );
}

#[test]
fn both_signatures_and_the_policy_authorizers_are_required() {
    let m = dec(&parts()).unwrap();
    let good_root = RootSignatureFacts {
        purpose: RELEASE_ROOT_PURPOSE,
        signer_is_release_root: true,
        covers_this_manifest: true,
    };
    let good = ReleaseEvidence {
        f_endorsement_verified: true,
        root_signature: Some(good_root),
        independent_approvals: 2,
        required_approvals: 2,
    };
    assert_eq!(m.check_authorized(&good), Ok(()));
    let not_enabled = Err(RecordError::new(RecordErrorKind::NotEnabled, 0));
    let mismatch = Err(RecordError::new(RecordErrorKind::ScopeMismatch, 0));
    // missing F endorsement; missing release-root signature; too few approvals
    assert_eq!(
        m.check_authorized(&ReleaseEvidence {
            f_endorsement_verified: false,
            ..good
        }),
        not_enabled
    );
    assert_eq!(
        m.check_authorized(&ReleaseEvidence {
            root_signature: None,
            ..good
        }),
        not_enabled
    );
    assert_eq!(
        m.check_authorized(&ReleaseEvidence {
            independent_approvals: 1,
            ..good
        }),
        not_enabled
    );
    // same bytes signed under purpose 1, by the log-issuance root, or over other bytes
    for root in [
        RootSignatureFacts {
            purpose: 1,
            ..good_root
        },
        RootSignatureFacts {
            signer_is_release_root: false,
            ..good_root
        },
        RootSignatureFacts {
            covers_this_manifest: false,
            ..good_root
        },
    ] {
        assert_eq!(
            m.check_authorized(&ReleaseEvidence {
                root_signature: Some(root),
                ..good
            }),
            mismatch
        );
    }
}
