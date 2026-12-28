use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::format::{decode_container, encode_container, BundlePayload, BUNDLE_MAGIC};

fn sample_payload() -> BundlePayload {
    let alg = HashAlgorithm::Sha384;
    let id1 = ObjectId::of_encoded(alg, b"pqvcs/blob/v1\0\0\0\0\x02hi");
    BundlePayload {
        hash_alg: alg,
        profile: Profile::Default,
        source_repo: [0x11; 16],
        revset: "main..feature".to_owned(),
        bases: vec![],
        tips: vec![id1.clone()],
        revisions: vec![id1.clone()],
        objects: vec![(id1, b"pqvcs/blob/v1\0\0\0\0\x02hi".to_vec())],
        operations: vec![b"op-bytes".to_vec()],
        signers: vec![b"signer-bytes".to_vec()],
        delegations: vec![([0x22; 16], b"del-bytes".to_vec())],
    }
}

#[test]
fn container_round_trips_deterministically() {
    let payload = sample_payload();
    let p1 = payload.encode().expect("encode 1");
    let p2 = payload.encode().expect("encode 2");
    assert_eq!(p1, p2);

    let container = encode_container(&p1, b"fake-sig").expect("container");
    let decoded = decode_container(&container).expect("decode");
    assert_eq!(decoded.payload, payload);
    assert_eq!(decoded.payload_bytes, p1);
    assert_eq!(decoded.signature_file_bytes, b"fake-sig");
}

#[test]
fn unknown_version_fails_closed() {
    let err = decode_container(b"ordinality-bundle/v99\0\0\0\0\0").unwrap_err();
    assert!(err.to_string().contains("unsupported or unrecognized"));
}

#[test]
fn hostile_length_prefix_fails_without_allocating() {
    let mut bad = BUNDLE_MAGIC.to_vec();
    bad.extend_from_slice(&u32::MAX.to_be_bytes());
    bad.extend_from_slice(&[0u8; 8]);
    let err = decode_container(&bad).unwrap_err();
    assert!(err.to_string().contains("exceeds remaining bundle input"));
}

#[test]
fn trailing_bytes_rejected() {
    let payload = sample_payload();
    let p = payload.encode().expect("encode");
    let mut container = encode_container(&p, b"sig").expect("container");
    container.push(0xff);
    let err = decode_container(&container).unwrap_err();
    assert!(err.to_string().contains("trailing data"));
}
