use pqvcs_server_error::error::RefusalReason;

// Feature: m4-server-core, AT-13/AT-C11: reserved families refuse exactly.
use pqvcs_server_ops_workflows::reserved::{
    capsule_kind, refuse_reserved, CapsuleKind, ReservedFamily, ReservedRefusalKind,
};

fn kind(input: &[u8]) -> (ReservedRefusalKind, usize) {
    let r = refuse_reserved(input);
    (r.kind(), r.position())
}

#[test]
fn exact_prefix_is_reserved_and_never_admitted() {
    for family in ReservedFamily::ALL {
        let mut bytes = family.prefix().to_vec();
        assert_eq!(
            kind(&bytes),
            (ReservedRefusalKind::Reserved(family), bytes.len())
        );
        bytes.extend_from_slice(b"any body at all");
        let r = refuse_reserved(&bytes);
        assert_eq!(r.kind(), ReservedRefusalKind::Reserved(family));
        assert_eq!(r.position(), family.prefix().len());
        assert_eq!(r.reason(), RefusalReason::CapabilityUnavailable);
        assert_eq!(r.domain_error().code(), "ERR_CAPABILITY_UNAVAILABLE");
    }
}

#[test]
fn prefix_vector_lengths() {
    assert_eq!(ReservedFamily::CoAuthorAttestation.prefix().len(), 29);
    assert_eq!(ReservedFamily::DepPointer.prefix().len(), 20);
    assert_eq!(ReservedFamily::LogFreeze.prefix().len(), 19);
    assert_eq!(ReservedFamily::SegmentGenesis.prefix().len(), 24);
}

#[test]
fn active_tag_v1_is_not_refused_as_reserved() {
    let r = refuse_reserved(b"pqvcs/tag/v1\0");
    assert_eq!(r.kind(), ReservedRefusalKind::UnregisteredType);
    assert_eq!(r.position(), 6);
    assert_ne!(r.reason(), RefusalReason::CapabilityUnavailable);
}

#[test]
fn named_mutants_refuse_at_exact_position() {
    let cases: &[(&[u8], ReservedRefusalKind, usize)] = &[
        (b"", ReservedRefusalKind::MalformedPrefix, 0),
        (b"pqvcs", ReservedRefusalKind::MalformedPrefix, 5),
        (b"Pqvcs/tag/v1\0", ReservedRefusalKind::MalformedPrefix, 0),
        (b"pqvcs/Tag/v1\0", ReservedRefusalKind::MalformedPrefix, 6),
        (b"pqvcs/tag/v1", ReservedRefusalKind::MalformedPrefix, 12),
        (
            b"pqvcs/tag/v1\x01",
            ReservedRefusalKind::MalformedPrefix,
            12,
        ),
        (b"pqvcs/tag/v01\0", ReservedRefusalKind::MalformedPrefix, 11),
        (b"pqvcs/tag/v0\0", ReservedRefusalKind::MalformedPrefix, 11),
        (b"pqvcs/tag/V1\0", ReservedRefusalKind::MalformedPrefix, 10),
        (b"pqvcs/tag/1\0", ReservedRefusalKind::MalformedPrefix, 10),
        (b"pqvcs/tag/v\0", ReservedRefusalKind::MalformedPrefix, 11),
        (
            b"pqvcs/tag/v99999999999\0",
            ReservedRefusalKind::MalformedPrefix,
            11,
        ),
        (
            b"pqvcs/co-author-attestation/v1\0",
            ReservedRefusalKind::MalformedPrefix,
            8,
        ),
        (
            b"pqvcs/coauthor_attestation/v1\0",
            ReservedRefusalKind::MalformedPrefix,
            14,
        ),
        (b"pqvcs/tag/v2\0", ReservedRefusalKind::UnregisteredType, 6),
        (
            b"pqvcs/coauthorattestation/v10\0",
            ReservedRefusalKind::UnknownVersion(ReservedFamily::CoAuthorAttestation),
            27,
        ),
        (
            b"pqvcs/log-freeze/v1\0",
            ReservedRefusalKind::MalformedPrefix,
            9,
        ),
        (
            b"pqvcs/segment-genesis/v1\0",
            ReservedRefusalKind::MalformedPrefix,
            13,
        ),
        (
            b"pqvcs/logfreeze/v3\0",
            ReservedRefusalKind::UnknownVersion(ReservedFamily::LogFreeze),
            17,
        ),
        (
            b"pqvcs/segmentgenesis/v01\0",
            ReservedRefusalKind::MalformedPrefix,
            22,
        ),
        (b"pqvcs/tags/v1\0", ReservedRefusalKind::UnregisteredType, 6),
        (
            b"pqvcs/authorevent/v1\0",
            ReservedRefusalKind::UnregisteredType,
            6,
        ),
    ];
    for (input, want_kind, want_pos) in cases {
        assert_eq!(kind(input), (*want_kind, *want_pos), "{input:?}");
    }
}

#[test]
fn every_single_byte_mutation_of_a_reserved_prefix_is_not_reserved() {
    for family in ReservedFamily::ALL {
        let original = family.prefix();
        for index in 0..original.len() {
            for value in 0..=u8::MAX {
                let mut bytes = original.to_vec();
                if bytes[index] == value {
                    continue;
                }
                bytes[index] = value;
                assert_ne!(
                    refuse_reserved(&bytes).kind(),
                    ReservedRefusalKind::Reserved(family),
                    "index {index} value {value}"
                );
            }
        }
    }
}

#[test]
fn every_truncation_is_refused_at_the_input_length_or_earlier() {
    for family in ReservedFamily::ALL {
        let original = family.prefix();
        for len in 0..original.len() {
            let r = refuse_reserved(&original[..len]);
            assert_eq!(r.kind(), ReservedRefusalKind::MalformedPrefix);
            assert!(r.position() <= len);
        }
    }
}

fn capsule(kind: u64) -> Vec<u8> {
    let mut bytes = b"pqvcs/capsule/v1\0".to_vec();
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes
}

#[test]
fn only_capsule_kind_two_is_active() {
    assert_eq!(capsule_kind(&capsule(2)), Ok(CapsuleKind::Proof));
    let mut with_body = capsule(2);
    with_body.extend_from_slice(b"anything");
    assert_eq!(capsule_kind(&with_body), Ok(CapsuleKind::Proof));
    for kind in [0, 1, 3, 4, 12, 13, 1 << 56, u64::MAX] {
        let r = capsule_kind(&capsule(kind)).unwrap_err();
        assert_eq!(r.kind(), ReservedRefusalKind::InactiveCapsuleKind(kind));
        assert_eq!(r.position(), 17);
        assert_eq!(r.reason(), RefusalReason::CapabilityUnavailable);
    }
}

#[test]
fn capsule_prefix_and_truncation_mutants() {
    let good = capsule(2);
    for len in 0..good.len() {
        let r = capsule_kind(&good[..len]).unwrap_err();
        assert_eq!(r.kind(), ReservedRefusalKind::MalformedPrefix);
        assert!(r.position() <= len);
    }
    for index in 0..17 {
        let mut bytes = good.clone();
        bytes[index] ^= 0x20;
        let r = capsule_kind(&bytes).unwrap_err();
        assert_eq!(
            (r.kind(), r.position()),
            (ReservedRefusalKind::MalformedPrefix, index)
        );
    }
    assert_eq!(
        capsule_kind(b"pqvcs/capsule/v2\0\0\0\0\0\0\0\0\x02")
            .unwrap_err()
            .position(),
        15
    );
}
