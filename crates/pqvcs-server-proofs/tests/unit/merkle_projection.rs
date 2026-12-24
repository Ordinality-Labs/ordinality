const HEAD_TAG: &[u8] = b"pqvcs/projection-head/v1\0";
const LEAF_PREFIX: u8 = 0x00;
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, HashAlg, TypedId};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_proofs::projected_carrier::CarrierKind;
use pqvcs_server_proofs::proof_preimage::NativeHasher;

use aws_lc_rs::digest;

use pqvcs_server_foundation::rec_codec::RecordErrorKind;
use pqvcs_server_proofs::bounded_proof_harness::{merkle_root_oracle, HarnessLimits};
use pqvcs_server_proofs::merkle_projection::{
    decode_projection_packages, encode_projected_record, encode_projection_packages,
    merkle_root_from_leaf_hashes, rebuild_verified_tiles, LeafCut, ProjectedRecord,
    ProjectionError, ProjectionHead, TileReference, MERKLE_TILE_HASHES,
};
use pqvcs_wire_test_support::wire as e;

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

fn valid_sha512_envelope(index: u64, prev_entry_hash: &[u8]) -> Vec<u8> {
    let width = prev_entry_hash.len();
    let mut out = pqvcs_server_ops::envelope_v2::TAG.to_vec();
    out.extend(e::u(index));
    out.extend(e::b(prev_entry_hash));
    out.extend(e::b(&vec![2; width]));
    out.extend(e::b(&vec![3; width]));
    out.extend(e::u(1_700_000_000_000));
    out.extend(e::u(4));
    out.extend(e::b(&[]));
    out.extend(e::d(0xd0));
    out.extend(e::d(0x10));
    out.extend(e::u(9));
    out.extend(e::d(0x20));
    out.extend(e::b(&[]));
    out.extend(e::b(&vec![5; width]));
    out.extend(e::b(&vec![6; width]));
    out.extend(e::b(&vec![7; width]));
    out.extend(e::u(5));
    out.extend(e::b(&vec![8; width]));
    out
}

fn synthetic_sha512_records(count: usize) -> Vec<ProjectedRecord> {
    let mut records = Vec::with_capacity(count);
    let mut previous = vec![0; 64];
    for index in 0..count {
        let envelope = valid_sha512_envelope(index as u64, &previous);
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
    head.tail_hashes.push(vec![0; 65]);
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
        signer: pqvcs_server_foundation::id::Digest48::from_array([7; 48]),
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

fn head_prefix(cut_size: u64, root_width: usize) -> Vec<u8> {
    let mut out = HEAD_TAG.to_vec();
    put_u64(&mut out, cut_size);
    put_b(&mut out, &vec![0; root_width]).expect("head root");
    out
}

#[test]
fn projection_head_count_bounds_are_checked_before_allocation() {
    let tile_count = 65_536u32;
    let cut_size = u64::from(tile_count) * MERKLE_TILE_HASHES as u64;
    let mut truncated_tiles = head_prefix(cut_size, 48);
    truncated_tiles.extend_from_slice(&tile_count.to_be_bytes());
    assert!(matches!(
        ProjectionHead::decode(&truncated_tiles, NativeHash::Sha384),
        Err(ProjectionError::HeadDecode(error))
            if error.kind == RecordErrorKind::Malformed
    ));

    let mut truncated_tail = head_prefix(255, 48);
    truncated_tail.extend_from_slice(&0u32.to_be_bytes());
    truncated_tail.extend_from_slice(&255u32.to_be_bytes());
    assert!(matches!(
        ProjectionHead::decode(&truncated_tail, NativeHash::Sha384),
        Err(ProjectionError::HeadDecode(error))
            if error.kind == RecordErrorKind::Malformed
    ));
}

#[test]
fn projection_head_counts_must_match_cut_before_entry_allocation() {
    let mut wrong_tile_count = head_prefix(0, 48);
    wrong_tile_count.extend_from_slice(&1u32.to_be_bytes());
    wrong_tile_count.resize(wrong_tile_count.len() + 8 + 4 + 48, 0);
    assert!(matches!(
        ProjectionHead::decode(&wrong_tile_count, NativeHash::Sha384),
        Err(ProjectionError::InvalidHead("tiles.cut"))
    ));

    let mut wrong_tail_count = head_prefix(0, 48);
    wrong_tail_count.extend_from_slice(&0u32.to_be_bytes());
    wrong_tail_count.extend_from_slice(&1u32.to_be_bytes());
    wrong_tail_count.resize(wrong_tail_count.len() + 4 + 48, 0);
    assert!(matches!(
        ProjectionHead::decode(&wrong_tail_count, NativeHash::Sha384),
        Err(ProjectionError::InvalidHead("tail.cut"))
    ));
}

fn replace_envelope(record: &mut ProjectedRecord, envelope: Vec<u8>) {
    record.envelope_digest = sha512(&envelope);
    let mut leaf_preimage = vec![LEAF_PREFIX];
    leaf_preimage.extend_from_slice(&envelope);
    record.leaf_hash = sha512(&leaf_preimage);
    record.envelope = envelope;
}

fn root_for_records(records: &[ProjectedRecord]) -> Vec<u8> {
    let leaf_hashes: Vec<Vec<u8>> = records
        .iter()
        .map(|record| record.leaf_hash.clone())
        .collect();
    merkle_root_from_leaf_hashes(&TestHasher, NativeHash::Sha512, &leaf_hashes)
        .expect("matching mutated cut root")
}

#[test]
fn rebuild_verifies_index_and_links_encoded_in_envelope_leaves() {
    let mut broken_link = synthetic_sha512_records(2);
    let correct_previous = broken_link[0].envelope_digest.clone();
    replace_envelope(&mut broken_link[1], valid_sha512_envelope(1, &[0; 64]));
    assert_eq!(broken_link[1].prev_entry_hash, correct_previous);
    let cut = LeafCut {
        size: 2,
        root: root_for_records(&broken_link),
    };
    assert!(matches!(
        rebuild_verified_tiles(&broken_link, &cut, NativeHash::Sha512, &TestHasher),
        Err(ProjectionError::InvalidInput("envelope.prevEntryHash"))
    ));

    let mut broken_index = synthetic_sha512_records(2);
    let correct_previous = broken_index[0].envelope_digest.clone();
    replace_envelope(
        &mut broken_index[1],
        valid_sha512_envelope(2, &correct_previous),
    );
    let cut = LeafCut {
        size: 2,
        root: root_for_records(&broken_index),
    };
    assert!(matches!(
        rebuild_verified_tiles(&broken_index, &cut, NativeHash::Sha512, &TestHasher),
        Err(ProjectionError::InvalidInput("envelope.index"))
    ));
}
