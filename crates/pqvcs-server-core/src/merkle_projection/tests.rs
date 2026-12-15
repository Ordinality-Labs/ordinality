use aws_lc_rs::digest;

use super::*;
use crate::bounded_proof_harness::{merkle_root_oracle, HarnessLimits};

struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        Some(digest::digest(algorithm, bytes).as_ref().to_vec())
    }
}

fn sha512(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA512, bytes).as_ref().to_vec()
}

fn synthetic_sha512_records(count: usize) -> Vec<ProjectedRecord> {
    let mut records = Vec::with_capacity(count);
    let mut previous = vec![0; 64];
    for index in 0..count {
        let envelope = [
            b"sha512-synthetic-envelope-".as_slice(),
            &(index as u64).to_be_bytes(),
        ]
        .concat();
        let envelope_digest = sha512(&envelope);
        let mut leaf_preimage = vec![LEAF_PREFIX];
        leaf_preimage.extend_from_slice(&envelope);
        let leaf_hash = sha512(&leaf_preimage);
        records.push(ProjectedRecord {
            index: index as u64,
            carrier: CarrierKind::Identity,
            frame_payload: Vec::new(),
            envelope,
            envelope_digest: envelope_digest.clone(),
            prev_entry_hash: previous,
            subject: TypedId {
                alg: HashAlg::Sha512,
                digest: sha512(&(index as u64).to_be_bytes()),
            },
            leaf_hash,
        });
        previous = envelope_digest;
    }
    records
}

#[test]
fn sha512_rebuild_uses_native_widths_and_matches_independent_oracle() {
    let records = synthetic_sha512_records(MERKLE_TILE_HASHES);
    let leaf_hashes: Vec<Vec<u8>> = records
        .iter()
        .map(|record| record.leaf_hash.clone())
        .collect();
    let root = merkle_root_from_leaf_hashes(&TestHasher, NativeHash::Sha512, &leaf_hashes)
        .expect("sha512 root");
    assert_eq!(root.len(), 64);
    let cut = LeafCut {
        size: MERKLE_TILE_HASHES as u64,
        root,
    };
    let rebuilt = rebuild_verified_tiles(&records, &cut, NativeHash::Sha512, &TestHasher)
        .expect("sha512 rebuild");
    assert_eq!(rebuilt.tiles.len(), 1);
    assert_eq!(rebuilt.tiles[0].bytes.len(), MERKLE_TILE_HASHES * 64);
    assert_eq!(rebuilt.tiles[0].digest.len(), 64);
    assert!(rebuilt.tail_hashes.is_empty());
    assert_eq!(rebuilt.head.cut_root.len(), 64);
    assert!(rebuilt
        .head
        .tiles
        .iter()
        .all(|tile| tile.digest.len() == 64));

    let encoded = rebuilt.head.encode().expect("encode head");
    let decoded = ProjectionHead::decode(&encoded, NativeHash::Sha512).expect("decode head");
    assert_eq!(decoded, rebuilt.head);

    let envelope_leaves: Vec<Vec<u8>> = records
        .iter()
        .map(|record| record.envelope.clone())
        .collect();
    let limits = HarnessLimits {
        max_input_bytes: 1_048_568,
        max_tree_leaves: 1_000_000,
        max_proof_nodes: 64,
        max_cases: 1,
        max_artifact_bytes: 1024,
    };
    let independent = merkle_root_oracle(
        &TestHasher,
        HashAlg::Sha512,
        &envelope_leaves,
        cut.size,
        &limits,
    )
    .expect("independent oracle");
    assert_eq!(cut.root, independent);
}

#[test]
fn wrong_width_leaf_and_semantically_inconsistent_head_fail_exactly() {
    let records = synthetic_sha512_records(1);
    assert!(matches!(
        merkle_root_from_leaf_hashes(
            &TestHasher,
            NativeHash::Sha384,
            &[records[0].leaf_hash.clone()]
        ),
        Err(ProjectionError::MerkleHashWidth { index: 0 })
    ));

    let mut head = ProjectionHead {
        cut_size: 1,
        cut_root: vec![0; 64],
        tiles: vec![TileReference {
            index: 0,
            digest: vec![1; 64],
        }],
        tail_hashes: Vec::new(),
    };
    let encoded = head.encode().expect("encode inconsistent head");
    assert!(matches!(
        ProjectionHead::decode(&encoded, NativeHash::Sha512),
        Err(ProjectionError::InvalidHead("tiles.cut"))
    ));
    head.tiles.clear();
    head.tail_hashes.push(vec![0; 63]);
    let encoded = head.encode().expect("encode wrong-width head");
    assert!(matches!(
        ProjectionHead::decode(&encoded, NativeHash::Sha512),
        Err(ProjectionError::InvalidHead("hash.width"))
    ));
}

#[test]
fn projection_package_list_uses_approved_length_prefixed_k_and_roundtrips() {
    let package = Package {
        role: Role::OriginalSubject,
        signer: crate::Digest48::from_array([7; 48]),
        sig_alg: b"test-algorithm".to_vec(),
        sig: b"test-signature".to_vec(),
    };
    let encoded =
        encode_projection_packages(std::slice::from_ref(&package)).expect("encode packages");
    assert_eq!(&encoded[..4], &1u32.to_be_bytes());
    assert_eq!(&encoded[4..12], &Role::OriginalSubject.code().to_be_bytes());
    assert_eq!(&encoded[12..16], &48u32.to_be_bytes());
    assert_eq!(&encoded[16..64], &[7; 48]);
    assert_eq!(
        decode_projection_packages(&encoded).expect("decode packages"),
        vec![package.clone()]
    );

    let record = encode_projected_record(b"envelope", b"payload", std::slice::from_ref(&package))
        .expect("encode projected record");
    let mut expected = Vec::new();
    put_b(&mut expected, b"envelope").expect("envelope B");
    put_b(&mut expected, b"payload").expect("payload B");
    expected.extend_from_slice(&encoded);
    assert_eq!(record, expected);
}
