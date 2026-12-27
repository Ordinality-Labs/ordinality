use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};

use pqvcs_server_ops_core::redacted::{CapsuleItem, CapsuleVariant, Redacted, TAG};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: redacted/v1 positive and single-field negatives

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("ctx", e::ctx(3)),
        ("original", e::id384(6)),
        ("originalJSeq", e::u(42)),
        ("originalHeader", e::id384(7)),
        ("redactionAuthorization", e::id384(8)),
        ("tombstoneGeneration", e::u(9)),
        ("status", e::u(1)),
        ("reasonCode", e::u(0)),
        ("region", e::b(b"eu-west-1")),
    ])
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<Redacted, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn dec(p: &Parts) -> Result<Redacted, RecordError> {
    Redacted::decode(&p.bytes())
}

#[test]
fn positives_match_offsets_and_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 18);
    assert_eq!(p.bytes().len(), 433);
    let marker = dec(&p).unwrap();
    assert_eq!(marker.signer_key_offset, 66);
    assert_eq!(marker.original_alg_offset, p.at("original") + 4);
    assert_eq!(marker.encode().unwrap(), p.bytes());
    for status in 1..=5 {
        let q = p.with("status", e::u(status));
        assert_eq!(dec(&q).unwrap().encode().unwrap(), q.bytes());
    }
    for reason in 0..=5 {
        assert!(dec(&p.with("reasonCode", e::u(reason))).is_ok());
    }
    let default = p.with("sh", e::sh_default());
    let default_marker = dec(&default).unwrap();
    assert_eq!(default_marker.signer_key_offset, 86);
    assert_eq!(default_marker.encode().unwrap(), default.bytes());
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/redacted/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    let mut sh = e::sh_strict();
    sh[4] ^= 1;
    assert_eq!(
        dec(&p.with("sh", sh)),
        fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
    );
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
    let q = p.with("ctx", bad_ctx);
    assert_eq!(dec(&q), fail(RecordErrorKind::Malformed, q.at("ctx") + 40));
    for name in ["original", "originalHeader", "redactionAuthorization"] {
        let bad_alg = [e::b(b"md5"), e::b(&[6; 48])].concat();
        let q = p.with(name, bad_alg);
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at(name) + 4),
            "{name} algorithm"
        );
        let bad_width = [e::b(b"sha512"), e::b(&[6; 48])].concat();
        let q = p.with(name, bad_width);
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::Malformed, q.at(name) + 10),
            "{name} width"
        );
    }
    for status in [0u64, 6] {
        let q = p.with("status", e::u(status));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("status") + 7)
        );
    }
    let q = p.with("reasonCode", e::u(6));
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::InvalidValue, q.at("reasonCode") + 7)
    );
    for bad_region in [
        e::b(b""),
        e::b(b"x"),
        e::b(&[b'a'; 33]),
        e::b(b"Bad-region"),
    ] {
        let q = p.with("region", bad_region);
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("region") + 4)
        );
    }
    let mut trailing = p.bytes();
    trailing.push(0);
    assert_eq!(
        Redacted::decode(&trailing),
        fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = Redacted::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn admission_checks_profile_and_usage_then_always_refuses_execution() {
    let p = parts();
    let marker = dec(&p).unwrap();
    let strict = ProfileSet::singleton(Profile::Strict);
    let key_at = 66;
    assert_eq!(
        marker.admit(&ProfileSet::singleton(Profile::Default), 4),
        Err(RecordError::new(
            RecordErrorKind::NotEnabled,
            p.at("sh") + 4
        ))
    );
    assert_eq!(
        marker.admit(&strict, 1),
        Err(RecordError::new(RecordErrorKind::ScopeMismatch, key_at))
    );
    for usage in [0u64, 8, 4 | 8, u64::MAX] {
        assert_eq!(
            marker.admit(&strict, usage),
            Err(RecordError::new(RecordErrorKind::InvalidValue, key_at)),
            "usage {usage}"
        );
    }
    for usage in [4u64, 5, 6, 7] {
        assert_eq!(
            marker.admit(&strict, usage),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0)),
            "usage {usage}"
        );
    }
}

fn signed_package(marker: &[u8], sig_alg: &[u8], sig: &[u8]) -> Vec<u8> {
    [e::b(marker), e::b(sig_alg), e::b(sig)].concat()
}

fn marker_content(
    marker: &[u8],
    sig_alg: &[u8],
    sig: &[u8],
    original_jseq: u64,
    auth_jseq: u64,
    last_status_jseq: u64,
) -> Vec<u8> {
    [
        e::b(&signed_package(marker, sig_alg, sig)),
        e::u(original_jseq),
        e::u(auth_jseq),
        e::u(last_status_jseq),
    ]
    .concat()
}

fn valid_marker() -> Vec<u8> {
    parts().bytes()
}

fn valid_marker_content() -> Vec<u8> {
    marker_content(&valid_marker(), b"ML-DSA-87", &[7; 64], 42, 50, 60)
}

fn capsule_parts(variant: u64, content: &[u8]) -> Parts {
    capsule_parts_for_original(e::id384(6), variant, content)
}

fn capsule_parts_for_original(original: Vec<u8>, variant: u64, content: &[u8]) -> Parts {
    Parts(vec![
        ("original", original),
        ("variant", e::u(variant)),
        ("content", e::b(content)),
    ])
}

fn valid_capsule() -> Parts {
    capsule_parts(2, &valid_marker_content())
}

fn dec_capsule(p: &Parts) -> Result<CapsuleItem, RecordError> {
    CapsuleItem::decode(&p.bytes())
}

fn cap_fail(kind: RecordErrorKind, offset: usize) -> Result<CapsuleItem, RecordError> {
    Err(RecordError::new(kind, offset))
}

#[test]
fn capsule_positive_variants_roundtrip() {
    let cas = capsule_parts(1, b"canonical-cas-bytes");
    assert_eq!(dec_capsule(&cas).unwrap().encode().unwrap(), cas.bytes());
    let marker = valid_capsule();
    let item = dec_capsule(&marker).unwrap();
    assert_eq!(item.encode().unwrap(), marker.bytes());
    match item.variant {
        CapsuleVariant::Marker {
            original_jseq,
            auth_jseq,
            last_status_jseq,
            ..
        } => assert_eq!((original_jseq, auth_jseq, last_status_jseq), (42, 50, 60)),
        CapsuleVariant::CasBytes(_) => panic!("wrong variant"),
    }
}

#[test]
fn capsule_outer_field_negatives_assert_the_exact_error() {
    let p = valid_capsule();
    for variant in [0u64, 3] {
        let q = capsule_parts(variant, &valid_marker_content());
        assert_eq!(
            dec_capsule(&q),
            cap_fail(RecordErrorKind::InvalidValue, q.at("variant") + 7)
        );
    }
    let empty_cas = capsule_parts(1, b"");
    assert_eq!(
        dec_capsule(&empty_cas),
        cap_fail(RecordErrorKind::InvalidValue, empty_cas.at("content"))
    );
    let huge = [e::id384(6), e::u(1), vec![0xff; 4]].concat();
    assert_eq!(
        CapsuleItem::decode(&huge),
        cap_fail(RecordErrorKind::Malformed, 70)
    );
    let mut trailing = p.bytes();
    trailing.push(0);
    assert_eq!(
        CapsuleItem::decode(&trailing),
        cap_fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
    );
}

#[test]
fn capsule_signature_package_negatives_use_absolute_offsets() {
    let marker = valid_marker();
    let content_base = valid_capsule().at("content") + 4;
    let full_sig = [7u8; 64];
    for (sig_alg, sig, prefix) in [
        (
            b"".as_slice(),
            full_sig.as_slice(),
            content_base + 8 + marker.len(),
        ),
        (
            b"ML-DSA-87".as_slice(),
            &[][..],
            content_base + 8 + marker.len() + 4 + 9,
        ),
    ] {
        let content = marker_content(&marker, sig_alg, sig, 42, 50, 60);
        let q = capsule_parts(2, &content);
        assert_eq!(
            dec_capsule(&q),
            cap_fail(RecordErrorKind::InvalidValue, prefix)
        );
    }

    let bad_marker = parts().with("tag", b"pqvcs/redacted/v2\0".to_vec()).bytes();
    let content = marker_content(&bad_marker, b"ML-DSA-87", &[7; 64], 42, 50, 60);
    let q = capsule_parts(2, &content);
    assert_eq!(
        dec_capsule(&q),
        cap_fail(RecordErrorKind::UnknownRecord, content_base + 8)
    );
}

#[test]
fn capsule_marker_binding_and_sequence_negatives_are_exact() {
    let marker = valid_marker();
    let sig_alg = b"ML-DSA-87";
    let sig = [7; 64];
    let content = valid_marker_content();
    let q = valid_capsule();
    let content_base = q.at("content") + 4;
    let signed_len = 4 + marker.len() + 4 + sig_alg.len() + 4 + sig.len();
    let original_jseq_at = content_base + 4 + signed_len;
    let last_status_at = original_jseq_at + 16;

    let wrong_original = capsule_parts_for_original(e::id384(9), 2, &content);
    let marker_original_alg_at = content_base + 8 + parts().at("original") + 4;
    assert_eq!(
        dec_capsule(&wrong_original),
        cap_fail(RecordErrorKind::ScopeMismatch, marker_original_alg_at)
    );

    let wrong_jseq_content = marker_content(&marker, sig_alg, &sig, 43, 50, 60);
    let wrong_jseq = capsule_parts(2, &wrong_jseq_content);
    assert_eq!(
        dec_capsule(&wrong_jseq),
        cap_fail(RecordErrorKind::ScopeMismatch, original_jseq_at + 7)
    );

    let bad_order_content = marker_content(&marker, sig_alg, &sig, 42, 61, 60);
    let bad_order = capsule_parts(2, &bad_order_content);
    assert_eq!(
        dec_capsule(&bad_order),
        cap_fail(RecordErrorKind::InvalidValue, last_status_at + 7)
    );

    let mut extra_content = content;
    let inside_end = content_base + extra_content.len();
    extra_content.push(0);
    let extra = capsule_parts(2, &extra_content);
    assert_eq!(
        dec_capsule(&extra),
        cap_fail(RecordErrorKind::TrailingBytes, inside_end)
    );
}

#[test]
fn capsule_every_truncation_is_refused_at_or_before_the_cut() {
    let ok = valid_capsule().bytes();
    for cut in 0..ok.len() {
        let err = CapsuleItem::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}
