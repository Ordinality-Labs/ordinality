use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_ops_core::legal_hold::{HoldOp, LegalHold, OpenHolds, TAG};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: legalhold/v1 positive and single-field negatives

fn item(fill: u8, seq: u64) -> Vec<u8> {
    [e::id384(fill), e::u(seq)].concat()
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("ctx", e::ctx(2)),
        ("op", e::u(1)),
        ("holdID", e::d(9)),
        ("region", e::b(b"us-east-1")),
        ("targetCut", e::u(42)),
        ("targets", e::list(&[item(1, 7), item(2, 8)])),
        ("acquireDigest", e::b(b"")),
    ])
}

fn release_parts(digest: &[u8]) -> Parts {
    parts()
        .with("op", e::u(2))
        .with("acquireDigest", e::b(digest))
}

fn list_count(count: u32, items: &[Vec<u8>]) -> Vec<u8> {
    [count.to_be_bytes().to_vec(), items.concat()].concat()
}

fn typed_id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<LegalHold, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn dec(p: &Parts) -> Result<LegalHold, RecordError> {
    LegalHold::decode(&p.bytes())
}

#[test]
fn positive_cases_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 19);
    assert_eq!(p.at("ctx"), 115);
    assert_eq!(p.at("op"), 203);
    assert_eq!(p.at("holdID"), 211);
    assert_eq!(p.at("region"), 231);
    assert_eq!(p.at("targetCut"), 244);
    assert_eq!(p.at("targets"), 252);
    assert_eq!(p.at("acquireDigest"), 396);
    assert_eq!(p.bytes().len(), 400);

    let mut cases = vec![
        p.clone(),
        p.with("sh", e::sh_default()),
        p.with("region", e::b(b"aa")),
        p.with("region", e::b(b"0123456789abcdefghijklmnopqrstuv")),
        release_parts(&[0x5a; 48]),
        release_parts(&[0x5a; 64]),
    ];
    cases.push(p.with("targetCut", e::u(u64::MAX)));
    for q in cases {
        let hold = dec(&q).unwrap();
        assert_eq!(hold.encode().unwrap(), q.bytes());
    }
    assert_eq!(dec(&p).unwrap().op, HoldOp::Acquire);
    assert_eq!(
        dec(&release_parts(&[0x5a; 48])).unwrap().op,
        HoldOp::Release
    );
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/legalhold/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );

    // bad signed headers: unknown profile and wrong strict Key_ID count
    let mut bad_profile = e::sh_strict();
    bad_profile[4] ^= 1;
    assert_eq!(
        dec(&p.with("sh", bad_profile)),
        fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
    );
    let bad_count = [
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(b"ML-DSA-87"),
        e::list(&[]),
    ]
    .concat();
    assert_eq!(
        dec(&p.with("sh", bad_count)),
        fail(RecordErrorKind::InvalidValue, p.at("sh") + 40)
    );

    // a CTX repo of neither 0 nor 16 bytes is malformed at its N prefix
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(2)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, p.at("ctx") + 40)
    );

    // op is the closed set 1 acquire, 2 release
    for op in [0u64, 3] {
        assert_eq!(
            dec(&p.with("op", e::u(op))),
            fail(RecordErrorKind::InvalidValue, p.at("op") + 7)
        );
    }

    // holdID is D, exactly 16 bytes
    for width in [15usize, 17] {
        assert_eq!(
            dec(&p.with("holdID", e::b(&vec![9; width]))),
            fail(RecordErrorKind::Malformed, p.at("holdID"))
        );
    }

    // region is [a-z0-9-]{2,32}; every violation is at the first content byte
    for region in [
        b"a".to_vec(),
        b"US".to_vec(),
        b"us_east".to_vec(),
        vec![b'a'; 33],
        vec![0xff, b'a'],
    ] {
        assert_eq!(
            dec(&p.with("region", e::b(&region))),
            fail(RecordErrorKind::InvalidValue, p.at("region") + 4),
            "region {region:?}"
        );
    }

    // the exact target object set is nonempty, sorted and unique
    assert_eq!(
        dec(&p.with("targets", e::list(&[]))),
        fail(RecordErrorKind::InvalidValue, p.at("targets"))
    );
    let first = item(1, 7);
    let second = item(2, 8);
    let second_item_at = p.at("targets") + 4 + first.len();
    for items in [
        vec![second.clone(), first.clone()],
        vec![first.clone(), first.clone()],
    ] {
        assert_eq!(
            dec(&p.with("targets", e::list(&items))),
            fail(RecordErrorKind::InvalidValue, second_item_at)
        );
    }

    // target IDs use a registered algorithm and the algorithm's digest width
    let bad_alg_id = [e::b(b"md5"), e::b(&[1; 48])].concat();
    let bad_alg_item = [bad_alg_id, e::u(7)].concat();
    assert_eq!(
        dec(&p.with("targets", e::list(&[bad_alg_item]))),
        fail(RecordErrorKind::InvalidValue, p.at("targets") + 4 + 4)
    );
    let bad_width_id = [e::b(b"sha384"), e::b(&[1; 47])].concat();
    let bad_width_item = [bad_width_id, e::u(7)].concat();
    assert_eq!(
        dec(&p.with("targets", e::list(&[bad_width_item]))),
        fail(RecordErrorKind::Malformed, p.at("targets") + 4 + 10)
    );

    // a high count cannot fit the minimum item width in the remaining input
    assert_eq!(
        dec(&p.with("targets", list_count(3, &[first.clone(), second.clone()]))),
        fail(RecordErrorKind::Malformed, p.at("targets"))
    );
    // a count of 2^32-1 with no items is refused before any allocation
    assert_eq!(
        dec(&p.with("targets", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, p.at("targets"))
    );

    // acquireDigest is empty exactly for acquire; release names a 48/64-byte digest
    assert_eq!(
        dec(&p.with("acquireDigest", e::b(&[1]))),
        fail(RecordErrorKind::InvalidValue, p.at("acquireDigest") + 4)
    );
    assert_eq!(
        dec(&release_parts(b"")),
        fail(RecordErrorKind::InvalidValue, p.at("acquireDigest"))
    );
    for width in [1usize, 47, 65] {
        assert_eq!(
            dec(&release_parts(&vec![0x5a; width])),
            fail(RecordErrorKind::Malformed, p.at("acquireDigest")),
            "width {width}"
        );
    }

    // bytes after acquireDigest are trailing bytes
    let mut trailing = p.bytes();
    trailing.push(0);
    assert_eq!(
        LegalHold::decode(&trailing),
        fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
    );
}

#[test]
fn truncation_is_refused_at_or_before_every_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = LegalHold::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
    // targetCut has no forbidden value; cutting inside its U is the field negative
    let cut = parts().at("targetCut") + 4;
    assert_eq!(
        LegalHold::decode(&ok[..cut]),
        fail(RecordErrorKind::Truncated, cut)
    );
}

#[test]
fn admission_is_core_but_requires_an_active_profile() {
    let p = parts();
    let hold = dec(&p).unwrap();
    assert_eq!(hold.admit(&ProfileSet::singleton(Profile::Strict)), Ok(()));
    assert_eq!(hold.admit(&ProfileSet::all()), Ok(()));
    assert_eq!(
        hold.admit(&ProfileSet::singleton(Profile::Default)),
        Err(RecordError::new(
            RecordErrorKind::NotEnabled,
            p.at("sh") + 4
        ))
    );

    let default_parts = p.with("sh", e::sh_default());
    let default_hold = dec(&default_parts).unwrap();
    assert_eq!(
        default_hold.admit(&ProfileSet::singleton(Profile::Default)),
        Ok(())
    );
    assert_eq!(
        default_hold.admit(&ProfileSet::singleton(Profile::Strict)),
        Err(RecordError::new(
            RecordErrorKind::NotEnabled,
            default_parts.at("sh") + 4
        ))
    );
}

#[test]
fn open_holds_apply_rules_and_refusals_leave_the_set_unchanged() {
    let p = parts();
    let acquire = dec(&p).unwrap();
    let digest = vec![0x5a; 48];
    let mut holds = OpenHolds::default();
    assert_eq!(holds.apply(&acquire, &digest), Ok(()));
    assert!(holds.is_held(&typed_id(1)));
    assert!(holds.is_held(&typed_id(2)));
    assert!(!holds.is_held(&typed_id(3)));
    assert!(holds.is_held_version(&typed_id(1), 7));
    assert!(!holds.is_held_version(&typed_id(1), 8));
    assert!(holds.is_held_version(&typed_id(2), 8));

    // an existing open holdID is never last-writer-wins
    let before = holds.clone();
    assert_eq!(
        holds.apply(&acquire, &digest),
        Err(RecordError::new(
            RecordErrorKind::MonotonicityViolation,
            p.at("holdID") + 4
        ))
    );
    assert_eq!(holds, before);

    // a digest that does not match the open acquire is an unknown unlock
    let rp = release_parts(&digest);
    let bad_digest = dec(&release_parts(&[0x33; 48])).unwrap();
    assert_eq!(
        holds.apply(&bad_digest, &digest),
        Err(RecordError::new(
            RecordErrorKind::InvalidValue,
            rp.at("acquireDigest") + 4
        ))
    );
    assert_eq!(holds, before);

    // scope, region and targets must be exactly those of the acquire
    let other_domain = [e::d(9), e::d(2), e::b(&[3; 16]), e::d(4), e::u(2)].concat();
    let wrong_ctx = dec(&rp.with("ctx", other_domain)).unwrap();
    assert_eq!(
        holds.apply(&wrong_ctx, &digest),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            rp.at("ctx")
        ))
    );
    assert_eq!(holds, before);
    let wrong_region = dec(&rp.with("region", e::b(b"eu-west-1"))).unwrap();
    assert_eq!(
        holds.apply(&wrong_region, &digest),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            rp.at("region") + 4
        ))
    );
    assert_eq!(holds, before);
    let wrong_targets = dec(&rp.with("targets", e::list(&[item(1, 7)]))).unwrap();
    assert_eq!(
        holds.apply(&wrong_targets, &digest),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            rp.at("targets")
        ))
    );
    assert_eq!(holds, before);

    // the exact digest, scope, region and targets remove the one hold;
    // a later policy epoch alone is not a scope change
    let release = dec(&rp.with("ctx", e::ctx(5))).unwrap();
    assert_eq!(holds.apply(&release, &digest), Ok(()));
    assert!(!holds.is_held(&typed_id(1)));
    assert!(!holds.is_held(&typed_id(2)));

    // with no open holdID the same digest is unknown; the empty set is unchanged
    let empty = holds.clone();
    assert_eq!(
        holds.apply(&release, &digest),
        Err(RecordError::new(
            RecordErrorKind::InvalidValue,
            rp.at("acquireDigest") + 4
        ))
    );
    assert_eq!(holds, empty);
}

#[test]
fn releasing_one_of_two_overlapping_holds_keeps_the_object_held() {
    let first_digest = vec![0x41; 48];
    let second_digest = vec![0x42; 48];
    let first_parts = parts()
        .with("holdID", e::d(10))
        .with("targets", e::list(&[item(1, 7), item(2, 8)]));
    let second_parts = parts()
        .with("holdID", e::d(11))
        .with("targets", e::list(&[item(2, 8), item(3, 9)]));
    let first_acquire = dec(&first_parts).unwrap();
    let second_acquire = dec(&second_parts).unwrap();

    let mut holds = OpenHolds::default();
    holds.apply(&first_acquire, &first_digest).unwrap();
    holds.apply(&second_acquire, &second_digest).unwrap();
    assert!(holds.is_held(&typed_id(2)));

    let first_release_parts = first_parts
        .with("op", e::u(2))
        .with("acquireDigest", e::b(&first_digest));
    let first_release = dec(&first_release_parts).unwrap();
    assert_eq!(holds.apply(&first_release, &first_digest), Ok(()));
    assert!(!holds.is_held(&typed_id(1)));
    assert!(holds.is_held(&typed_id(2)));
    assert!(holds.is_held(&typed_id(3)));

    let second_release_parts = second_parts
        .with("op", e::u(2))
        .with("acquireDigest", e::b(&second_digest));
    let second_release = dec(&second_release_parts).unwrap();
    assert_eq!(holds.apply(&second_release, &second_digest), Ok(()));
    assert!(!holds.is_held(&typed_id(2)));
    assert!(!holds.is_held(&typed_id(3)));
}
