use super::{
    HashAlg, Profile, ProfileSet, Reader, RecordError, RecordErrorKind, RefusalReason, TypedId,
};
use pqvcs_wire_test_support::rec_codec as e;

// Feature: m4-server-core, Property AT-13/AT-C11: shared record primitives refuse exactly

#[test]
fn strict_header_is_96_bytes_and_admits_only_active_profiles() {
    let bytes = e::sh_strict();
    assert_eq!(bytes.len(), 96);
    let mut r = Reader::new(&bytes);
    let sh = r.signed_header().unwrap();
    assert_eq!(sh.profile, Profile::Strict);
    assert_eq!(sh.admit(&ProfileSet::singleton(Profile::Strict)), Ok(()));
    assert_eq!(
        sh.admit(&ProfileSet::singleton(Profile::Default)),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 4))
    );
    let mut out = Vec::new();
    sh.encode(&mut out).unwrap();
    assert_eq!(out, bytes);
}

#[test]
fn header_mutants_fail_with_exact_positions() {
    // unknown profile
    let mut m = e::sh_strict();
    m[4] ^= 1;
    assert_eq!(
        Reader::new(&m).signed_header(),
        Err(RecordError::new(RecordErrorKind::InvalidValue, 4))
    );
    // composite algorithm under the strict profile
    let m = [
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(b"id-MLDSA87-ECDSA-P384-SHA512"),
        e::list(&[e::k(1)]),
    ]
    .concat();
    assert_eq!(
        Reader::new(&m).signed_header(),
        Err(RecordError::new(RecordErrorKind::InvalidValue, 31))
    );
    // strict with two Key_IDs
    let m = [
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(b"ML-DSA-87"),
        e::list(&[e::k(1), e::k(2)]),
    ]
    .concat();
    assert_eq!(
        Reader::new(&m).signed_header(),
        Err(RecordError::new(RecordErrorKind::InvalidValue, 40))
    );
    // composite with one Key_ID
    let m = [
        e::b(b"pqvcs-profile-default-v1"),
        e::b(b"id-MLDSA87-ECDSA-P384-SHA512"),
        e::list(&[e::k(1)]),
    ]
    .concat();
    assert_eq!(
        Reader::new(&m).signed_header(),
        Err(RecordError::new(RecordErrorKind::InvalidValue, 60))
    );
}

#[test]
fn lengths_are_checked_before_allocating() {
    // a count of 2^32-1 with no items
    let mut m = vec![0xff; 4];
    m.extend_from_slice(&[0; 8]);
    assert_eq!(
        Reader::new(&m).count(4),
        Err(RecordError::new(RecordErrorKind::Malformed, 0))
    );
    // a B length beyond the input
    assert_eq!(
        Reader::new(&[0, 0, 0, 9, 1, 2]).b().map(|s| s.start),
        Err(RecordError::new(RecordErrorKind::Malformed, 0))
    );
    // N cut short
    assert_eq!(
        Reader::new(&[0, 0]).n(),
        Err(RecordError::new(RecordErrorKind::Truncated, 2))
    );
}

#[test]
fn id_rejects_unknown_algorithm_and_wrong_width() {
    let bad_alg = [e::b(b"sha385"), e::b(&[0; 48])].concat();
    assert_eq!(
        Reader::new(&bad_alg).id(),
        Err(RecordError::new(RecordErrorKind::InvalidValue, 4))
    );
    let bad_width = [e::b(b"sha512"), e::b(&[0; 48])].concat();
    assert_eq!(
        Reader::new(&bad_width).id(),
        Err(RecordError::new(RecordErrorKind::Malformed, 10))
    );
}

#[test]
fn id_list_must_be_sorted_and_unique() {
    let a = e::id384(1);
    let b = e::id384(2);
    let sorted = e::list(&[a.clone(), b.clone()]);
    assert_eq!(Reader::new(&sorted).id_list(false).map(|v| v.len()), Ok(2));
    let reversed = e::list(&[b.clone(), a.clone()]);
    assert_eq!(
        Reader::new(&reversed).id_list(false),
        Err(RecordError::new(RecordErrorKind::InvalidValue, 4 + a.len()))
    );
    let dup = e::list(&[a.clone(), a.clone()]);
    assert_eq!(
        Reader::new(&dup).id_list(false),
        Err(RecordError::new(RecordErrorKind::InvalidValue, 4 + a.len()))
    );
    assert_eq!(Reader::new(&dup).id_list(true).map(|v| v.len()), Ok(2));
}

#[test]
fn ctx_roundtrips_and_checks_repo_width() {
    let bytes = e::ctx(7);
    assert_eq!(bytes.len(), 88);
    let ctx = Reader::new(&bytes).ctx().unwrap();
    let mut out = Vec::new();
    ctx.encode(&mut out).unwrap();
    assert_eq!(out, bytes);
    let bad = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(0)].concat();
    assert_eq!(
        Reader::new(&bad).ctx(),
        Err(RecordError::new(RecordErrorKind::Malformed, 40))
    );
}

#[test]
fn tag_mismatch_is_unknown_record_at_zero() {
    assert_eq!(
        Reader::new(b"pqvcs/x/v1\0").tag(b"pqvcs/y/v1\0"),
        Err(RecordError::new(RecordErrorKind::UnknownRecord, 0))
    );
    assert_eq!(
        Reader::new(b"pqvcs/y").tag(b"pqvcs/y/v1\0"),
        Err(RecordError::new(RecordErrorKind::Truncated, 7))
    );
}

#[test]
fn reasons_map_to_the_canonical_refusals() {
    assert_eq!(
        RecordError::new(RecordErrorKind::NotEnabled, 0).reason(),
        RefusalReason::CapabilityUnavailable
    );
    assert_eq!(
        RecordError::new(RecordErrorKind::Truncated, 3).reason(),
        RefusalReason::MalformedInput
    );
}

#[test]
fn typed_id_sha384_constructors() {
    let filled = TypedId::sha384_filled(0xab);
    assert_eq!(filled.alg, HashAlg::Sha384);
    assert_eq!(filled.digest, vec![0xab; HashAlg::Sha384.width()]);

    let custom = TypedId::sha384(vec![1, 2, 3]);
    assert_eq!(custom.alg, HashAlg::Sha384);
    assert_eq!(custom.digest, vec![1, 2, 3]);

    let from_slice = TypedId::sha384([0xcd; 48].as_slice());
    assert_eq!(from_slice.alg, HashAlg::Sha384);
    assert_eq!(from_slice.digest, vec![0xcd; 48]);
}
