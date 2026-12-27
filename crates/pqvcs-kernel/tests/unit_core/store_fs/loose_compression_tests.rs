use std::fs;

use super::{FsStore, HashAlgorithm, ObjectId, ObjectStore, TestDir, MAX_OBJECT_LEN};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::object::Blob;

#[test]
fn loose_objects_compress_eligible_payloads_and_keep_incompressible_raw() {
    let dir = TestDir::new("loose-comp-roundtrip");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Compressible payload: stored with NUL-prefixed header and smaller than raw.
    let compressible = Blob {
        content: b"pub fn repeatable_rust_line() -> usize { 42 }\n".repeat(128),
    }
    .encode()
    .unwrap();
    let comp_id = store.put(&compressible).unwrap();
    let comp_disk = fs::read(store.object_path(&comp_id)).unwrap();
    assert_eq!(&comp_disk[..7], b"\0ORDLO\x01");
    assert!(
        comp_disk.len() < compressible.len(),
        "expected compressed loose file ({}) < raw ({})",
        comp_disk.len(),
        compressible.len()
    );
    assert_eq!(store.get(&comp_id).unwrap(), compressible);

    // Tiny payload: stored raw verbatim.
    let tiny = Blob {
        content: b"hi".to_vec(),
    }
    .encode()
    .unwrap();
    let tiny_id = store.put(&tiny).unwrap();
    let tiny_disk = fs::read(store.object_path(&tiny_id)).unwrap();
    assert_eq!(tiny_disk, tiny);
    assert_eq!(store.get(&tiny_id).unwrap(), tiny);

    // Random incompressible payload: stored raw verbatim.
    let mut rand_bytes = vec![0u8; 4096];
    aws_lc_rs::rand::fill(&mut rand_bytes).unwrap();
    let random_blob = Blob {
        content: rand_bytes,
    }
    .encode()
    .unwrap();
    let rand_id = store.put(&random_blob).unwrap();
    let rand_disk = fs::read(store.object_path(&rand_id)).unwrap();
    assert_eq!(rand_disk, random_blob);
    assert_eq!(store.get(&rand_id).unwrap(), random_blob);
}

#[test]
fn loose_reads_legacy_raw_and_lz4_framed_and_staged_batch_objects() {
    let dir = TestDir::new("loose-legacy-and-batch");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // 1. Legacy raw loose object written directly to disk.
    let legacy = Blob {
        content: b"legacy uncompressed loose payload ".repeat(64),
    }
    .encode()
    .unwrap();
    let legacy_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &legacy);
    let legacy_path = store.object_path(&legacy_id);
    fs::create_dir_all(legacy_path.parent().unwrap()).unwrap();
    fs::write(&legacy_path, &legacy).unwrap();
    assert_eq!(store.get(&legacy_id).unwrap(), legacy);

    // 2. LZ4-framed loose object (`\0ORDLO\x01\x01...`) written to disk.
    let lz4_obj = Blob {
        content: b"lz4 framed loose object payload ".repeat(64),
    }
    .encode()
    .unwrap();
    let lz4_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &lz4_obj);
    let lz4_path = store.object_path(&lz4_id);
    let compressed_lz4 = lz4_flex::block::compress(&lz4_obj);
    let mut framed_lz4 = Vec::with_capacity(12 + compressed_lz4.len());
    framed_lz4.extend_from_slice(b"\0ORDLO\x01");
    framed_lz4.push(1); // LOOSE_COMP_LZ4
    framed_lz4.extend_from_slice(&u32::try_from(lz4_obj.len()).unwrap().to_be_bytes());
    framed_lz4.extend_from_slice(&compressed_lz4);
    fs::create_dir_all(lz4_path.parent().unwrap()).unwrap();
    fs::write(&lz4_path, &framed_lz4).unwrap();
    assert_eq!(store.get(&lz4_id).unwrap(), lz4_obj);

    // 3. FsStoreBatch stages compressed loose object and reads it before finish().
    let batched = Blob {
        content: b"batched compressed loose payload ".repeat(128),
    }
    .encode()
    .unwrap();
    let batch = store.batch();
    let batched_id = batch.put(&batched).unwrap();
    assert_eq!(batch.get(&batched_id).unwrap(), batched);
    batch.finish().unwrap();

    let batched_disk = fs::read(store.object_path(&batched_id)).unwrap();
    assert_eq!(&batched_disk[..7], b"\0ORDLO\x01");
    assert!(batched_disk.len() < batched.len());
    assert_eq!(store.get(&batched_id).unwrap(), batched);
}

#[test]
fn corrupted_compressed_loose_headers_and_frames_return_integrity_error() {
    let dir = TestDir::new("loose-corrupt-headers");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let blob = Blob {
        content: b"corrupt loose header test content ".repeat(64),
    }
    .encode()
    .unwrap();
    let id = store.put(&blob).unwrap();
    let path = store.object_path(&id);
    let valid_disk = fs::read(&path).unwrap();
    assert_eq!(&valid_disk[..7], b"\0ORDLO\x01");

    let assert_integrity = |label: &str, bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        assert!(
            matches!(
                store.get(&id),
                Err(KernelError::Integrity(ref bad)) if *bad == id
            ),
            "case '{label}' must return KernelError::Integrity"
        );
    };

    // 1. Truncated header (< 12 bytes starting with NUL)
    assert_integrity("single-nul", &[0]);
    assert_integrity("short-header", &valid_disk[..11]);

    // 2. Bad magic
    let mut bad_magic = valid_disk.clone();
    bad_magic[3] ^= 0xFF;
    assert_integrity("bad-magic", &bad_magic);

    // 3. Unknown codec byte
    let mut bad_codec = valid_disk.clone();
    bad_codec[7] = 0x7F;
    assert_integrity("unknown-codec", &bad_codec);

    // 4. Oversized declared uncompressed length (> MAX_OBJECT_LEN)
    let mut oversized_plus_one = valid_disk.clone();
    oversized_plus_one[8..12]
        .copy_from_slice(&u32::try_from(MAX_OBJECT_LEN + 1).unwrap().to_be_bytes());
    assert_integrity("oversized-max-plus-1", &oversized_plus_one);

    let mut oversized_u32_max = valid_disk.clone();
    oversized_u32_max[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_integrity("oversized-u32-max", &oversized_u32_max);

    // 5. Truncated zstd frame
    assert_integrity("truncated-zstd", &valid_disk[..valid_disk.len() - 4]);
    assert_integrity("empty-zstd-payload", &valid_disk[..12]);

    // 6. Trailing garbage after valid zstd frame
    let mut trailing = valid_disk.clone();
    trailing.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    assert_integrity("trailing-garbage", &trailing);

    // 7. Declared uncompressed length mismatch (smaller than actual)
    let mut wrong_len = valid_disk.clone();
    wrong_len[8..12].copy_from_slice(&16u32.to_be_bytes());
    assert_integrity("declared-len-mismatch", &wrong_len);

    // 8. Bit flip inside compressed payload
    let mut flipped = valid_disk.clone();
    let mid = 12 + (flipped.len() - 12) / 2;
    flipped[mid] ^= 0x01;
    assert_integrity("flipped-payload-bit", &flipped);
}
