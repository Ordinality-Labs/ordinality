use pqvcs_server_foundation::wire::WireErrorKind;

// Feature: m4-server-core, Property AT-13/AT-C11: rootdigest/v2 strict grammar
use pqvcs_server_identity::rootdigest_v2::{
    decode, encode, RootPurpose, PAYLOAD_OFFSET, PURPOSE_DECISIVE_OFFSET,
};
use pqvcs_wire_test_support::wire as e;

fn record(purpose: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = b"pqvcs/rootdigest/v2\0".to_vec();
    v.extend(e::u(purpose));
    v.extend(e::b(payload));
    v
}

fn cert() -> Vec<u8> {
    let mut v = b"pqvcs/logkeycert/v2\0".to_vec();
    v.extend(e::d(1));
    v
}

fn genesis(ty: u64) -> Vec<u8> {
    let mut v = b"pqvcs/authority-event/v1\0".to_vec();
    v.extend(e::u(ty));
    v.extend(e::d(2));
    v
}

fn successor() -> Vec<u8> {
    let mut v = e::d(0xd0);
    v.extend(e::k(1));
    v
}

fn manifest() -> Vec<u8> {
    let mut v = b"pqvcs/release-manifest/v1\0".to_vec();
    v.extend(e::u(1));
    v
}

fn valid() -> Vec<(u64, Vec<u8>)> {
    vec![
        (1, cert()),
        (2, genesis(0)),
        (3, successor()),
        (4, manifest()),
    ]
}

fn err(bytes: &[u8], expected: Option<RootPurpose>) -> (WireErrorKind, usize) {
    let e = decode(bytes, expected).expect_err("must refuse");
    (e.kind, e.offset)
}

#[test]
fn positives_and_layout() {
    for (purpose, payload) in valid() {
        let bytes = record(purpose, &payload);
        assert_eq!(bytes.len(), 32 + payload.len());
        let d = decode(&bytes, None).expect("valid");
        assert_eq!(d.purpose.value(), purpose);
        assert_eq!(d.payload, payload);
        assert_eq!(encode(d.purpose, &payload).expect("encode"), bytes);
        assert!(decode(&bytes, Some(d.purpose)).is_ok());
    }
}

#[test]
fn unknown_purpose_is_invalid_at_27() {
    for purpose in [0, 5, u64::MAX] {
        assert_eq!(
            err(&record(purpose, &cert()), None),
            (WireErrorKind::InvalidValue, PURPOSE_DECISIVE_OFFSET)
        );
    }
}

#[test]
fn purposes_never_cross_sign() {
    for (purpose, _) in valid() {
        for (other, payload) in valid() {
            if other == purpose {
                continue;
            }
            assert_eq!(
                err(&record(purpose, &payload), None),
                (WireErrorKind::ScopeMismatch, PAYLOAD_OFFSET),
                "purpose {purpose} over payload of {other}"
            );
            let p = RootPurpose::from_u64(purpose).expect("valid");
            let e = encode(p, &payload).expect_err("encode refuses");
            assert_eq!(
                (e.kind, e.offset),
                (WireErrorKind::ScopeMismatch, PAYLOAD_OFFSET)
            );
        }
    }
    // Purpose 2 needs a genesis event, not any authority event.
    assert_eq!(
        err(&record(2, &genesis(1)), None),
        (WireErrorKind::ScopeMismatch, PAYLOAD_OFFSET)
    );
    assert_eq!(
        err(&record(3, b""), None),
        (WireErrorKind::ScopeMismatch, PAYLOAD_OFFSET)
    );
}

#[test]
fn expected_purpose_is_pinned() {
    let bytes = record(1, &cert());
    assert_eq!(
        err(&bytes, Some(RootPurpose::AuthorityGenesis)),
        (WireErrorKind::ScopeMismatch, PURPOSE_DECISIVE_OFFSET)
    );
}

#[test]
fn truncation_trailing_tag_and_length() {
    for (purpose, payload) in valid() {
        let bytes = record(purpose, &payload);
        for len in 0..bytes.len() {
            let e = decode(&bytes[..len], None).expect_err("truncated");
            assert!(
                matches!(
                    e.kind,
                    WireErrorKind::Truncated
                        | WireErrorKind::Malformed
                        | WireErrorKind::UnknownRecord
                ),
                "len {len}: {e}"
            );
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            err(&extra, None),
            (WireErrorKind::TrailingBytes, bytes.len())
        );
    }
    let mut wrong = record(1, &cert());
    wrong[18] = b'1';
    assert_eq!(err(&wrong, None), (WireErrorKind::UnknownRecord, 0));
    let mut overrun = record(1, &cert());
    overrun[28..32].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(err(&overrun, None), (WireErrorKind::Malformed, 28));
}
