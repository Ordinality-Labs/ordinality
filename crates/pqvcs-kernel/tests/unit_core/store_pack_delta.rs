use std::fs;

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::{
    get_from_packs, write_pack, write_v1_pack, COMP_LZ4, COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW,
    COMP_OFS_DELTA_ZSTD, COMP_RAW, COMP_ZSTD, ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN,
    TRAILER_LEN,
};

#[test]
fn v2_pack_handles_unrelated_random_and_shifted_versioned_chunks() {
    let dir_v1 = TestDir::new("pack-v1-shifted-rand");
    let dir_v2 = TestDir::new("pack-v2-shifted-rand");
    let packs_v1 = dir_v1.path().join("packs");
    let packs_v2 = dir_v2.path().join("packs");

    let mut objects = Vec::new();
    // 12 unrelated pseudo-random 8 KiB blobs (same size bucket & domain tag).
    for seed in 0..12u64 {
        let mut state = 0xD1B5_4A32_D192_ED03u64.wrapping_mul(seed + 1);
        let mut content = Vec::with_capacity(8_192);
        while content.len() < 8_192 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            content.extend_from_slice(&z.to_le_bytes());
        }
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        objects.push((id, encoded));
    }

    // 8 shifted-offset versions of an 8 KiB pseudo-random blob (prepend 0..7 bytes).
    let mut base_state = 0x1234_5678_9ABC_DEF0u64;
    let mut base_content = Vec::with_capacity(8_192);
    while base_content.len() < 8_192 {
        base_state = base_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (base_state ^ (base_state >> 30)).wrapping_mul(0x94D0_49BB_1331_11EB);
        base_content.extend_from_slice(&z.to_le_bytes());
    }
    for shift in 0..8usize {
        let mut content = vec![b'S'; shift];
        content.extend_from_slice(&base_content[..8_192 - shift]);
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        objects.push((id, encoded));
    }

    let v1_sum = write_v1_pack(&packs_v1, HashAlgorithm::Sha384, objects.clone()).unwrap();
    let v2_sum = write_pack(&packs_v2, HashAlgorithm::Sha384, objects.clone()).unwrap();
    assert!(
        v2_sum.pack_bytes + 40_000 < v1_sum.pack_bytes,
        "expected shifted versioned blobs to delta-compress: v1={} v2={}",
        v1_sum.pack_bytes,
        v2_sum.pack_bytes
    );

    let v2_bytes = fs::read(&v2_sum.pack_path).unwrap();
    let body_len = v2_bytes.len() - TRAILER_LEN;
    let mut pos = HEADER_LEN;
    let mut delta_count = 0usize;
    let mut raw_count = 0usize;
    while pos < body_len {
        match v2_bytes[pos] {
            COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_LZ4 | COMP_OFS_DELTA_ZSTD => delta_count += 1,
            COMP_RAW => raw_count += 1,
            COMP_LZ4 | COMP_ZSTD => {}
            other => panic!("unexpected comp mode {other}"),
        }
        let stored_len =
            u32::from_be_bytes(v2_bytes[pos + 5..pos + 9].try_into().unwrap()) as usize;
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
    }
    assert_eq!(pos, body_len);
    assert!(delta_count >= 7, "expected >=7 deltas, got {delta_count}");
    assert!(
        raw_count >= 12,
        "expected >=12 raw entries, got {raw_count}"
    );

    for (id, expected) in &objects {
        assert_eq!(
            get_from_packs(&packs_v2, id).unwrap(),
            Some(expected.clone())
        );
    }
}
