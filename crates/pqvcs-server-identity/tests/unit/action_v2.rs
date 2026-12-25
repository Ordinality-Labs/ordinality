use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_identity::action_v2::{classify, ActionV2, Expect, Version, TAG, V1_TAG};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-04/AT-05: action/v2 binds domain, log and scope

fn expect() -> Expect {
    Expect {
        domain: [1; 16],
        repo_log: [2; 16],
        repo_id: [3; 16],
        native: HashAlg::Sha384,
    }
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("domain", e::d(1)),
        ("repoLog", e::d(2)),
        ("type", e::u(1)),
        ("actor", e::k(9)),
        ("device", e::b(b"dev")),
        ("delegation", e::b(&[7; 48])),
        ("run", e::b(b"run")),
        ("repo", e::d(3)),
        ("paths", e::list(&[e::b(b"a"), e::b(b"b")])),
        ("baseIndex", e::u(5)),
        ("base", e::b(&[6; 48])),
        ("inputs", e::list(&[e::id384(1)])),
        ("outputs", e::list(&[e::id384(2), e::id384(3)])),
        ("intent", e::id384(4)),
        ("time", e::u(99)),
    ])
}

fn dec(p: &Parts) -> Result<ActionV2, RecordError> {
    ActionV2::decode(&p.bytes(), &expect())
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<ActionV2, RecordError> {
    Err(RecordError::new(kind, offset))
}

#[test]
fn positive_roundtrips_and_sh_sits_at_offset_16() {
    let p = parts();
    assert_eq!(TAG.len(), 16);
    assert_eq!(p.at("sh"), 16);
    let action = dec(&p).unwrap();
    assert_eq!(action.encode().unwrap(), p.bytes());
    assert_eq!(action.signed_header.profile_offset, 20);
    assert_eq!(
        action.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
    // no delegation, no base, no intent
    let bare = p
        .with("delegation", e::b(b""))
        .with("run", e::b(b""))
        .with("baseIndex", e::u(0))
        .with("base", e::b(b""))
        .with("intent", e::b(b""));
    let bare_action = dec(&bare).unwrap();
    assert_eq!(bare_action.intent, None);
    assert_eq!(bare_action.encode().unwrap(), bare.bytes());
}

#[test]
fn foreign_domain_log_or_repo_with_same_key_is_scope_mismatch() {
    let p = parts();
    assert_eq!(
        dec(&p.with("domain", e::d(8))),
        fail(RecordErrorKind::ScopeMismatch, p.at("domain") + 4)
    );
    assert_eq!(
        dec(&p.with("repoLog", e::d(8))),
        fail(RecordErrorKind::ScopeMismatch, p.at("repoLog") + 4)
    );
    assert_eq!(
        dec(&p.with("repo", e::d(8))),
        fail(RecordErrorKind::ScopeMismatch, p.at("repo") + 4)
    );
    // the same bytes decode under the matching pins only
    let foreign = Expect {
        domain: [8; 16],
        ..expect()
    };
    assert_eq!(
        ActionV2::decode(&p.bytes(), &foreign),
        fail(RecordErrorKind::ScopeMismatch, p.at("domain") + 4)
    );
}

#[test]
fn v1_tag_is_unknown_for_v2_but_classified_historical() {
    let v1 = p_with_tag(V1_TAG);
    assert_eq!(classify(&v1), Version::V1Historical);
    assert_eq!(
        ActionV2::decode(&v1, &expect()),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    assert_eq!(classify(&parts().bytes()), Version::V2);
    assert_eq!(classify(b"pqvcs/other/v1\0"), Version::Unknown);
}

fn p_with_tag(tag: &[u8]) -> Vec<u8> {
    parts().with("tag", tag.to_vec()).bytes()
}

#[test]
fn single_field_negatives_assert_exact_errors() {
    let p = parts();
    assert_eq!(
        dec(&p.with("type", e::u(0))),
        fail(RecordErrorKind::InvalidValue, p.at("type") + 7)
    );
    assert_eq!(
        dec(&p.with("type", e::u(11))),
        fail(RecordErrorKind::InvalidValue, p.at("type") + 7)
    );
    assert_eq!(
        dec(&p.with("actor", e::b(&[9; 47]))),
        fail(RecordErrorKind::Malformed, p.at("actor"))
    );
    // delegation without run, and run without delegation
    assert_eq!(
        dec(&p.with("run", e::b(b""))),
        fail(RecordErrorKind::InvalidValue, p.at("run") + 4)
    );
    assert_eq!(
        dec(&p.with("delegation", e::b(b""))),
        fail(RecordErrorKind::InvalidValue, p.at("run") - 48 + 4)
    );
    // base: empty with a nonzero index, and present with index 0 is a real base
    assert_eq!(
        dec(&p.with("base", e::b(b""))),
        fail(RecordErrorKind::InvalidValue, p.at("base") + 4)
    );
    assert!(dec(&p.with("baseIndex", e::u(0))).is_ok_and(|a| a.base_entry.len() == 48));
    assert_eq!(
        dec(&p.with("baseIndex", e::u(0)).with("base", e::b(b""))).map(|a| a.base_index),
        Ok(0)
    );
    // base of a foreign width
    assert_eq!(
        dec(&p.with("base", e::b(&[6; 64]))),
        fail(RecordErrorKind::Malformed, p.at("base"))
    );
    // paths unsorted or duplicate: error at the second item's prefix
    let second = p.at("paths") + 4 + 5;
    for paths in [
        e::list(&[e::b(b"b"), e::b(b"a")]),
        e::list(&[e::b(b"a"), e::b(b"a")]),
    ] {
        assert_eq!(
            dec(&p.with("paths", paths)),
            fail(RecordErrorKind::InvalidValue, second)
        );
    }
    // an unknown intent algorithm
    assert_eq!(
        dec(&p.with("intent", [e::b(b"md5"), e::b(&[4; 48])].concat())),
        fail(RecordErrorKind::InvalidValue, p.at("intent") + 4)
    );
    // trailing byte
    let mut t = p.bytes();
    t.push(0);
    assert_eq!(
        ActionV2::decode(&t, &expect()),
        fail(RecordErrorKind::TrailingBytes, t.len() - 1)
    );
}

#[test]
fn every_truncation_is_refused() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = ActionV2::decode(&ok[..cut], &expect()).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed | RecordErrorKind::UnknownRecord => {
                assert!(err.offset <= cut, "cut {cut}");
            }
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn inactive_profile_is_not_admitted() {
    let action = dec(&parts()).unwrap();
    assert_eq!(
        action.admit(&ProfileSet::singleton(Profile::Default)),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 20))
    );
}
