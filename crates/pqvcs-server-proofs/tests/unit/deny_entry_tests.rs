use super::intake_fence::{deny, hash, package, TestHash};
use pqvcs_server_foundation::rec_codec::{HashAlg, MAX_RECORD_BYTES};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_proofs::intake_fence::{
    DenyEntry, DenyPackage, MAX_DENY_PACKAGES, MAX_DIGEST_WIDTH,
};

#[test]
fn deny_entry_encode_into_clears_buffer_and_matches_encode() {
    let genesis = deny(0, Vec::new(), 21);
    let expected_genesis = genesis.encode().unwrap();
    let mut buf = vec![0xaa; 64];
    genesis.encode_into(&mut buf).unwrap();
    assert_eq!(buf, expected_genesis);
    assert_eq!(DenyEntry::decode(&buf).unwrap(), genesis);

    let next = deny(1, hash(HashAlg::Sha384, &expected_genesis), 22);
    let expected_next = next.encode().unwrap();
    next.encode_into(&mut buf).unwrap();
    assert_eq!(buf, expected_next);
    assert_eq!(DenyEntry::decode(&buf).unwrap(), next);

    let digest_single =
        pqvcs_server_proofs::floor_custody::deny_entry_digest(&TestHash, HashAlg::Sha384, &next)
            .unwrap();
    buf.extend_from_slice(b"stale-tail");
    let digest_reused = pqvcs_server_proofs::floor_custody::deny_entry_digest_into(
        &TestHash,
        HashAlg::Sha384,
        &next,
        &mut buf,
    )
    .unwrap();
    assert_eq!(digest_reused, digest_single);
    assert_eq!(buf, expected_next);
}

#[test]
fn deny_entry_encode_into_matches_decode_errors_and_clears_on_failure() {
    let cases: Vec<DenyEntry> = vec![
        // Fence 0 with non-empty prev_hash
        deny(0, vec![1; 48], 21),
        // Fence 0 with oversized prev_hash (> MAX_DIGEST_WIDTH)
        deny(0, vec![1; MAX_DIGEST_WIDTH + 1], 21),
        // Fence > 0 with empty prev_hash
        deny(1, Vec::new(), 21),
        // Fence > 0 with invalid-width prev_hash
        deny(1, vec![1; 32], 21),
        // Invalid old_root width
        {
            let mut e = deny(0, Vec::new(), 21);
            e.old_root = vec![1; 32];
            e
        },
        // Oversized old_root (> MAX_DIGEST_WIDTH)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.old_root = vec![1; MAX_DIGEST_WIDTH + 1];
            e
        },
        // installed != expected + 1
        {
            let mut e = deny(0, Vec::new(), 21);
            e.installed = e.expected;
            e
        },
        // expected == u64::MAX overflow
        {
            let mut e = deny(0, Vec::new(), 21);
            e.expected = u64::MAX;
            e.installed = 0;
            e
        },
        // Empty stop_payload
        {
            let mut e = deny(0, Vec::new(), 21);
            e.stop_payload.clear();
            e
        },
        // Empty packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages.clear();
            e
        },
        // Too many packages (> MAX_DENY_PACKAGES)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = (0..=MAX_DENY_PACKAGES)
                .map(|i| DenyPackage {
                    role: 1,
                    signer: [i as u8; 48],
                    algorithm: b"ML-DSA-87".to_vec(),
                    signature: vec![1; 8],
                })
                .collect();
            e
        },
        // Invalid package role (0, 10, 12)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(0)];
            e
        },
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(10)];
            e
        },
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(12)];
            e
        },
        // Empty package algorithm
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].algorithm.clear();
            e
        },
        // Empty package signature
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].signature.clear();
            e
        },
        // Oversized package signature (> MAX_SIGNATURE_BYTES)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].signature = vec![7; MAX_SIGNATURE_BYTES + 1];
            e
        },
        // Unsorted packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(5), package(4)];
            e
        },
        // Duplicate packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(4), package(4)];
            e
        },
        // Record exceeding MAX_RECORD_BYTES
        {
            let mut e = deny(0, Vec::new(), 21);
            e.stop_payload = vec![0x5a; MAX_RECORD_BYTES];
            e
        },
    ];

    let mut buf = Vec::new();
    for (idx, entry) in cases.iter().enumerate() {
        let decode_err = DenyEntry::decode(&entry.build().unwrap()).unwrap_err();
        buf.clear();
        buf.extend_from_slice(b"leftover-bytes");
        let encode_into_err = entry.encode_into(&mut buf).unwrap_err();
        assert_eq!(
            encode_into_err, decode_err,
            "case {idx}: encode_into error mismatch"
        );
        assert!(buf.is_empty(), "case {idx}: buffer not cleared on error");
        assert_eq!(
            entry.encode().unwrap_err(),
            decode_err,
            "case {idx}: encode error mismatch"
        );
    }
}
