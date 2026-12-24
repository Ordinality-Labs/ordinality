use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use std::fs::{self};
use std::io::{self};

use crate::unit::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::*;

#[test]
fn round_trip_compressed_and_raw_objects() {
    let dir = TestDir::new("pack-roundtrip");
    let packs = dir.path().join("packs");

    // Highly compressible blob
    let compressible = Blob {
        content: vec![b'A'; 16_384],
    }
    .encode()
    .unwrap();
    let id1 = ObjectId::of_encoded(HashAlgorithm::Sha384, &compressible);

    // Tiny / incompressible blob
    let tiny = Blob {
        content: b"hi".to_vec(),
    }
    .encode()
    .unwrap();
    let id2 = ObjectId::of_encoded(HashAlgorithm::Sha384, &tiny);

    // Random incompressible blob
    let mut rand_bytes = vec![0u8; 4096];
    aws_lc_rs::rand::fill(&mut rand_bytes).unwrap();
    let random_blob = Blob {
        content: rand_bytes,
    }
    .encode()
    .unwrap();
    let id3 = ObjectId::of_encoded(HashAlgorithm::Sha384, &random_blob);

    let summary = write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![
            (id1.clone(), compressible.clone()),
            (id2.clone(), tiny.clone()),
            (id3.clone(), random_blob.clone()),
            // Duplicate should be deduplicated
            (id1.clone(), compressible.clone()),
        ],
    )
    .unwrap();

    assert_eq!(summary.object_count, 3);
    assert!(
        summary.pack_bytes < summary.uncompressed_bytes,
        "expected compression: pack={} uncompressed={}",
        summary.pack_bytes,
        summary.uncompressed_bytes
    );

    assert!(contains_in_packs(&packs, &id1).unwrap());
    assert!(contains_in_packs(&packs, &id2).unwrap());
    assert!(contains_in_packs(&packs, &id3).unwrap());
    assert_eq!(get_from_packs(&packs, &id1).unwrap(), Some(compressible));
    assert_eq!(get_from_packs(&packs, &id2).unwrap(), Some(tiny));
    assert_eq!(get_from_packs(&packs, &id3).unwrap(), Some(random_blob));

    let missing = ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing");
    assert!(!contains_in_packs(&packs, &missing).unwrap());
    assert_eq!(get_from_packs(&packs, &missing).unwrap(), None);
}

#[test]
fn corrupt_pack_payload_returns_integrity_error() {
    let dir = TestDir::new("pack-corrupt");
    let packs = dir.path().join("packs");

    let blob = Blob {
        content: b"hello packfile world ".repeat(100),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

    let summary = write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).unwrap();

    // Flip a byte inside the pack payload
    let mut data = fs::read(&summary.pack_path).unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0xFF;
    fs::write(&summary.pack_path, &data).unwrap();

    assert!(matches!(
        get_from_packs(&packs, &id),
        Err(KernelError::Integrity(ref got)) if *got == id
    ));
}

#[test]
fn corrupt_index_returns_invalid_data() {
    let dir = TestDir::new("idx-corrupt");
    let packs = dir.path().join("packs");

    let blob = Blob {
        content: b"indexed".to_vec(),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

    let summary = write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).unwrap();

    let mut idx = fs::read(&summary.idx_path).unwrap();
    idx[HEADER_LEN + 1] ^= 0x01;
    fs::write(&summary.idx_path, &idx).unwrap();

    assert!(matches!(
        get_from_packs(&packs, &id),
        Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn simulated_crash_before_idx_publish_leaves_pack_orphaned() {
    let dir = TestDir::new("pack-crash");
    let packs = dir.path().join("packs");

    let blob = Blob {
        content: b"crash test".to_vec(),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);

    publish_hook::fail_before_idx();
    assert!(write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), blob)]).is_err());

    // No published index exists, so readers ignore the orphaned .pack.
    assert!(!contains_in_packs(&packs, &id).unwrap());
    assert_eq!(get_from_packs(&packs, &id).unwrap(), None);

    // Orphaned .pack is discoverable for GC cleanup.
    let orphans = list_orphaned_packs(&packs).unwrap();
    assert_eq!(orphans.len(), 1);
}

#[test]
fn write_pack_produces_byte_identical_pack_and_index_across_orders() {
    let dir_a = TestDir::new("pack-det-a");
    let dir_b = TestDir::new("pack-det-b");
    let packs_a = dir_a.path().join("packs");
    let packs_b = dir_b.path().join("packs");

    let mut objects: Vec<(ObjectId, Vec<u8>)> = (0..64)
        .map(|i| {
            let content = if i % 3 == 0 {
                vec![u8::try_from(i).unwrap(); 2048]
            } else {
                format!("deterministic-entry-{i}").into_bytes()
            };
            let encoded = Blob { content }.encode().unwrap();
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
            (id, encoded)
        })
        .collect();

    let sum_a = write_pack(&packs_a, HashAlgorithm::Sha384, objects.clone()).unwrap();
    objects.reverse();
    objects.push(objects[0].clone());
    let sum_b = write_pack(&packs_b, HashAlgorithm::Sha384, objects).unwrap();

    assert_eq!(sum_a.object_count, sum_b.object_count);
    assert_eq!(sum_a.pack_bytes, sum_b.pack_bytes);
    assert_eq!(sum_a.idx_bytes, sum_b.idx_bytes);
    assert_eq!(sum_a.pack_path.file_name(), sum_b.pack_path.file_name());
    assert_eq!(
        fs::read(&sum_a.pack_path).unwrap(),
        fs::read(&sum_b.pack_path).unwrap()
    );
    assert_eq!(
        fs::read(&sum_a.idx_path).unwrap(),
        fs::read(&sum_b.idx_path).unwrap()
    );
}

#[test]
fn pack_trailer_crc_matches_full_scan_across_raw_and_lz4_entries() {
    let dir = TestDir::new("pack-trailer-crc");
    let packs = dir.path().join("packs");

    let compressible = Blob {
        content: vec![b'Z'; 12_288],
    }
    .encode()
    .unwrap();
    let id_lz4 = ObjectId::of_encoded(HashAlgorithm::Sha384, &compressible);

    let tiny = Blob {
        content: b"raw".to_vec(),
    }
    .encode()
    .unwrap();
    let id_tiny = ObjectId::of_encoded(HashAlgorithm::Sha384, &tiny);

    let empty = Blob {
        content: Vec::new(),
    }
    .encode()
    .unwrap();
    let id_empty = ObjectId::of_encoded(HashAlgorithm::Sha384, &empty);

    let mut rand_bytes = vec![0u8; 4096];
    aws_lc_rs::rand::fill(&mut rand_bytes).unwrap();
    let random_blob = Blob {
        content: rand_bytes,
    }
    .encode()
    .unwrap();
    let id_raw = ObjectId::of_encoded(HashAlgorithm::Sha384, &random_blob);

    let summary = write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![
            (id_lz4.clone(), compressible.clone()),
            (id_tiny.clone(), tiny.clone()),
            (id_empty.clone(), empty.clone()),
            (id_raw.clone(), random_blob.clone()),
        ],
    )
    .unwrap();

    let pack_bytes = fs::read(&summary.pack_path).unwrap();
    assert_eq!(u64::try_from(pack_bytes.len()).unwrap(), summary.pack_bytes);
    assert!(pack_bytes.len() > HEADER_LEN + TRAILER_LEN);

    let body_len = pack_bytes.len() - TRAILER_LEN;
    let expected_crc = crc32c::crc32c(&pack_bytes[..body_len]);
    let actual_crc = u32::from_be_bytes(pack_bytes[body_len..].try_into().unwrap());
    assert_eq!(actual_crc, expected_crc);

    // Verify both raw and LZ4 entries are present in the written pack.
    let mut saw_raw = false;
    let mut saw_lz4 = false;
    let mut pos = HEADER_LEN;
    while pos < body_len {
        let comp = pack_bytes[pos];
        match comp {
            COMP_RAW => saw_raw = true,
            COMP_LZ4 => saw_lz4 = true,
            other => panic!("unexpected compression flag {other}"),
        }
        let stored_len =
            u32::from_be_bytes(pack_bytes[pos + 5..pos + 9].try_into().unwrap()) as usize;
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
    }
    assert_eq!(pos, body_len);
    assert!(saw_raw, "expected at least one raw entry");
    assert!(saw_lz4, "expected at least one LZ4 entry");

    assert_eq!(get_from_packs(&packs, &id_lz4).unwrap(), Some(compressible));
    assert_eq!(get_from_packs(&packs, &id_tiny).unwrap(), Some(tiny));
    assert_eq!(get_from_packs(&packs, &id_empty).unwrap(), Some(empty));
    assert_eq!(get_from_packs(&packs, &id_raw).unwrap(), Some(random_blob));
}
