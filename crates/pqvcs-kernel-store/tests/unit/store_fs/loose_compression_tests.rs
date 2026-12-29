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

#[test]
fn loose_compression_opt_out_helper_respects_enabled_flag() {
    use std::borrow::Cow;

    use pqvcs_kernel_store::fs::{decode_loose_object_bytes, encode_loose_bytes_with_enabled};

    let canonical = Blob {
        content: b"compressible-opt-out-test-payload-".repeat(128),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &canonical);

    let disabled = encode_loose_bytes_with_enabled(&canonical, false);
    assert!(
        matches!(disabled, Cow::Borrowed(_)),
        "opt-out must borrow canonical bytes without allocating"
    );
    assert_eq!(disabled.as_ref(), canonical.as_slice());

    let enabled = encode_loose_bytes_with_enabled(&canonical, true);
    assert!(
        matches!(enabled, Cow::Owned(_)),
        "enabled compression must produce a framed buffer for compressible input"
    );
    assert_eq!(&enabled[..7], b"\0ORDLO\x01");
    assert_eq!(enabled[7], 2); // LOOSE_COMP_ZSTD
    assert_eq!(
        &enabled[8..12],
        &u32::try_from(canonical.len()).unwrap().to_be_bytes()
    );
    assert!(enabled.len() < canonical.len());
    assert_eq!(
        decode_loose_object_bytes(&id, enabled.into_owned()).unwrap(),
        canonical
    );
}

#[test]
fn loose_compression_skips_compressed_magic_headers_for_blobs_and_chunks() {
    use std::borrow::Cow;

    use pqvcs_kernel::object::Chunk;
    use pqvcs_kernel_store::fs::encode_loose_bytes_with_enabled;

    let magics: &[(&str, &[u8])] = &[
        ("zstd", &[0x28, 0xB5, 0x2F, 0xFD]),
        ("gzip", &[0x1F, 0x8B, 0x08]),
        ("zip", &[0x50, 0x4B, 0x03, 0x04]),
        ("png", &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
        ("jpeg", &[0xFF, 0xD8, 0xFF]),
        ("xz", &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]),
        ("woff2", b"wOF2"),
    ];

    for (label, magic) in magics {
        // Append highly compressible trailing bytes so compression would easily
        // shrink the object if the magic check did not short-circuit first.
        let mut content = magic.to_vec();
        content.extend(std::iter::repeat_n(b'A', 4096));

        let blob = Blob {
            content: content.clone(),
        }
        .encode()
        .unwrap();
        let encoded_blob = encode_loose_bytes_with_enabled(&blob, true);
        assert!(
            matches!(encoded_blob, Cow::Borrowed(_)),
            "blob with {label} magic must skip compression"
        );
        assert_eq!(encoded_blob.as_ref(), blob.as_slice());

        let chunk = Chunk { content }.encode().unwrap();
        let encoded_chunk = encode_loose_bytes_with_enabled(&chunk, true);
        assert!(
            matches!(encoded_chunk, Cow::Borrowed(_)),
            "chunk with {label} magic must skip compression"
        );
        assert_eq!(encoded_chunk.as_ref(), chunk.as_slice());
    }
}

#[test]
fn loose_compression_prefix_probe_rejects_large_incompressible_prefix_and_keeps_small_blobs() {
    use std::borrow::Cow;

    use pqvcs_kernel::object::Chunk;
    use pqvcs_kernel_store::fs::{decode_loose_object_bytes, encode_loose_bytes_with_enabled};

    // Large (> 16 KiB) hybrid chunk: 8 KiB incompressible random prefix +
    // 16 KiB highly compressible tail. Full Zstd would shrink this to ~8.2 KiB,
    // so Cow::Borrowed proves the 8 KiB prefix probe rejected it early.
    let mut hybrid_large = vec![0u8; 8 * 1024];
    aws_lc_rs::rand::fill(&mut hybrid_large).unwrap();
    // Avoid accidentally colliding with a compressed magic prefix.
    hybrid_large[0] = b'X';
    hybrid_large.extend(std::iter::repeat_n(b'B', 16 * 1024));
    let large_chunk = Chunk {
        content: hybrid_large,
    }
    .encode()
    .unwrap();
    let large_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &large_chunk);
    let encoded_large = encode_loose_bytes_with_enabled(&large_chunk, true);
    assert!(
        matches!(encoded_large, Cow::Borrowed(_)),
        "large chunk with incompressible 8 KiB prefix must be skipped by prefix probe"
    );
    assert_eq!(
        decode_loose_object_bytes(&large_id, encoded_large.into_owned()).unwrap(),
        large_chunk
    );

    // Small (<= 16 KiB) hybrid blob: 4 KiB random prefix + 8 KiB compressible tail.
    // Because payload <= 16 KiB, it bypasses the prefix probe and still compresses.
    let mut hybrid_small = vec![0u8; 4 * 1024];
    aws_lc_rs::rand::fill(&mut hybrid_small).unwrap();
    hybrid_small[0] = b'Y';
    hybrid_small.extend(std::iter::repeat_n(b'C', 8 * 1024));
    let small_blob = Blob {
        content: hybrid_small,
    }
    .encode()
    .unwrap();
    let small_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &small_blob);
    let encoded_small = encode_loose_bytes_with_enabled(&small_blob, true);
    assert!(
        matches!(encoded_small, Cow::Owned(_)),
        "small <= 16 KiB blob must bypass prefix probe and compress"
    );
    assert_eq!(&encoded_small[..7], b"\0ORDLO\x01");
    assert_eq!(encoded_small[7], 2);
    assert!(encoded_small.len() < small_blob.len());
    assert_eq!(
        decode_loose_object_bytes(&small_id, encoded_small.into_owned()).unwrap(),
        small_blob
    );
}

#[test]
fn loose_compression_large_compressible_chunk_round_trips_exact_wire_format() {
    use std::borrow::Cow;

    use pqvcs_kernel::object::Chunk;
    use pqvcs_kernel_store::fs::{decode_loose_object_bytes, encode_loose_bytes_with_enabled};

    let chunk = Chunk {
        content: b"ordinality-compressible-large-chunk-record-0123456789\n".repeat(1024),
    }
    .encode()
    .unwrap();
    assert!(chunk.len() > 32 * 1024);
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &chunk);

    let encoded = encode_loose_bytes_with_enabled(&chunk, true);
    assert!(matches!(encoded, Cow::Owned(_)));
    assert_eq!(&encoded[..7], b"\0ORDLO\x01");
    assert_eq!(encoded[7], 2); // LOOSE_COMP_ZSTD
    assert_eq!(
        &encoded[8..12],
        &u32::try_from(chunk.len()).unwrap().to_be_bytes()
    );
    assert!(encoded.len() < chunk.len());

    let decoded = decode_loose_object_bytes(&id, encoded.into_owned()).unwrap();
    assert_eq!(decoded, chunk);
}
