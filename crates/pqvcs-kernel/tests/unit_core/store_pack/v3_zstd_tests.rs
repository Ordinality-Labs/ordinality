use std::fs;

use super::{
    get_from_packs, write_pack, write_v2_pack, COMP_OFS_DELTA_ZSTD, COMP_ZSTD, ENTRY_HEADER_LEN,
    HEADER_LEN,
};
use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::fs::MAX_OBJECT_LEN;

fn build_single_entry_pack(
    magic: &[u8; 8],
    comp: u8,
    uncompressed_len: u32,
    payload: &[u8],
    id: &ObjectId,
) -> (Vec<u8>, Vec<u8>) {
    let mut pack = Vec::new();
    let mut pack_hdr = [0u8; HEADER_LEN];
    pack_hdr[..8].copy_from_slice(magic);
    pack_hdr[8] = 1; // SHA-384
    pack_hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    pack.extend_from_slice(&pack_hdr);

    let offset = pack.len() as u64;
    let stored_len = u32::try_from(payload.len()).unwrap();
    let mut entry_hdr = [0u8; ENTRY_HEADER_LEN];
    entry_hdr[0] = comp;
    entry_hdr[1..5].copy_from_slice(&uncompressed_len.to_be_bytes());
    entry_hdr[5..9].copy_from_slice(&stored_len.to_be_bytes());
    let mut entry_crc = crc32c::crc32c(&entry_hdr);
    entry_crc = crc32c::crc32c_append(entry_crc, payload);
    pack.extend_from_slice(&entry_hdr);
    pack.extend_from_slice(payload);
    pack.extend_from_slice(&entry_crc.to_be_bytes());

    let pack_crc = crc32c::crc32c(&pack);
    pack.extend_from_slice(&pack_crc.to_be_bytes());

    let mut idx = Vec::new();
    let mut idx_hdr = [0u8; HEADER_LEN];
    idx_hdr[..8].copy_from_slice(b"ORDPIDX\x01");
    idx_hdr[8] = 1; // SHA-384
    idx_hdr[9] = 48;
    idx_hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    idx.extend_from_slice(&idx_hdr);
    idx.extend_from_slice(id.digest());
    idx.extend_from_slice(&offset.to_be_bytes());
    idx.extend_from_slice(&stored_len.to_be_bytes());
    idx.extend_from_slice(&uncompressed_len.to_be_bytes());
    let idx_crc = crc32c::crc32c(&idx);
    idx.extend_from_slice(&idx_crc.to_be_bytes());

    (pack, idx)
}

#[test]
fn v3_zstd_pack_beats_v2_lz4_on_rust_source_payloads() {
    let dir_v2 = TestDir::new("pack-v3-vs-v2-v2");
    let dir_v3 = TestDir::new("pack-v3-vs-v2-v3");
    let packs_v2 = dir_v2.path().join("packs");
    let packs_v3 = dir_v3.path().join("packs");

    let mut objects = Vec::new();
    for i in 0..8usize {
        let mut content = String::new();
        for j in 0..120usize {
            content.push_str(&format!(
                "pub fn compute_value_{i}_{j}(input: &[u8]) -> u64 {{ input.len() as u64 + {} }}\n",
                i * 1000 + j
            ));
        }
        let encoded = Blob {
            content: content.into_bytes(),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        objects.push((id, encoded));
    }

    let sum_v2 = write_v2_pack(&packs_v2, HashAlgorithm::Sha384, objects.clone()).unwrap();
    let sum_v3 = write_pack(&packs_v3, HashAlgorithm::Sha384, objects.clone()).unwrap();

    assert!(
        sum_v3.pack_bytes < sum_v2.pack_bytes,
        "expected v3 zstd pack ({}) < v2 lz4 pack ({})",
        sum_v3.pack_bytes,
        sum_v2.pack_bytes
    );

    for (id, expected) in &objects {
        assert_eq!(
            get_from_packs(&packs_v2, id).unwrap(),
            Some(expected.clone())
        );
        assert_eq!(
            get_from_packs(&packs_v3, id).unwrap(),
            Some(expected.clone())
        );
    }
}

#[test]
fn v1_and_v2_packs_reject_zstd_codecs_with_integrity_error() {
    let blob = Blob {
        content: b"zstd version gating test payload ".repeat(64),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);
    let zstd_payload = zstd::bulk::compress(&blob, 3).unwrap();
    let uncompressed_len = u32::try_from(blob.len()).unwrap();

    for (label, magic) in [("v1", b"ORDPACK\x01"), ("v2", b"ORDPACK\x02")] {
        let dir = TestDir::new(&format!("pack-reject-zstd-{label}"));
        let packs = dir.path().join("packs");
        fs::create_dir_all(&packs).unwrap();
        let (pack_bytes, idx_bytes) =
            build_single_entry_pack(magic, COMP_ZSTD, uncompressed_len, &zstd_payload, &id);
        fs::write(packs.join("pack-test.pack"), pack_bytes).unwrap();
        fs::write(packs.join("pack-test.idx"), idx_bytes).unwrap();
        assert!(
            matches!(
                get_from_packs(&packs, &id),
                Err(KernelError::Integrity(ref bad)) if *bad == id
            ),
            "{label} pack must reject COMP_ZSTD"
        );
    }

    // Valid ORDPACK\x03 with the same payload must succeed.
    let dir_v3 = TestDir::new("pack-accept-zstd-v3");
    let packs_v3 = dir_v3.path().join("packs");
    fs::create_dir_all(&packs_v3).unwrap();
    let (pack_bytes, idx_bytes) = build_single_entry_pack(
        b"ORDPACK\x03",
        COMP_ZSTD,
        uncompressed_len,
        &zstd_payload,
        &id,
    );
    fs::write(packs_v3.join("pack-test.pack"), pack_bytes).unwrap();
    fs::write(packs_v3.join("pack-test.idx"), idx_bytes).unwrap();
    assert_eq!(get_from_packs(&packs_v3, &id).unwrap(), Some(blob));
}

#[test]
fn v3_zstd_rejects_truncated_trailing_garbage_and_oversized_declared_lengths() {
    let blob = Blob {
        content: b"integrity check zstd frame payload ".repeat(64),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);
    let valid_zstd = zstd::bulk::compress(&blob, 3).unwrap();
    let uncompressed_len = u32::try_from(blob.len()).unwrap();

    // 1. Truncated zstd frame
    {
        let dir = TestDir::new("pack-v3-truncated-zstd");
        let packs = dir.path().join("packs");
        fs::create_dir_all(&packs).unwrap();
        let truncated = &valid_zstd[..valid_zstd.len() / 2];
        let (pack_bytes, idx_bytes) =
            build_single_entry_pack(b"ORDPACK\x03", COMP_ZSTD, uncompressed_len, truncated, &id);
        fs::write(packs.join("pack-test.pack"), pack_bytes).unwrap();
        fs::write(packs.join("pack-test.idx"), idx_bytes).unwrap();
        assert!(matches!(
            get_from_packs(&packs, &id),
            Err(KernelError::Integrity(ref bad)) if *bad == id
        ));
    }

    // 2. Trailing garbage after a valid zstd frame
    {
        let dir = TestDir::new("pack-v3-trailing-zstd");
        let packs = dir.path().join("packs");
        fs::create_dir_all(&packs).unwrap();
        let mut with_garbage = valid_zstd.clone();
        with_garbage.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let (pack_bytes, idx_bytes) = build_single_entry_pack(
            b"ORDPACK\x03",
            COMP_ZSTD,
            uncompressed_len,
            &with_garbage,
            &id,
        );
        fs::write(packs.join("pack-test.pack"), pack_bytes).unwrap();
        fs::write(packs.join("pack-test.idx"), idx_bytes).unwrap();
        assert!(matches!(
            get_from_packs(&packs, &id),
            Err(KernelError::Integrity(ref bad)) if *bad == id
        ));
    }

    // 3. Oversized declared uncompressed_len (> MAX_OBJECT_LEN)
    {
        let dir = TestDir::new("pack-v3-oversized-zstd");
        let packs = dir.path().join("packs");
        fs::create_dir_all(&packs).unwrap();
        let oversized = u32::try_from(MAX_OBJECT_LEN + 1).unwrap();
        let (pack_bytes, idx_bytes) =
            build_single_entry_pack(b"ORDPACK\x03", COMP_ZSTD, oversized, &valid_zstd, &id);
        fs::write(packs.join("pack-test.pack"), pack_bytes).unwrap();
        fs::write(packs.join("pack-test.idx"), idx_bytes).unwrap();
        assert!(matches!(
            get_from_packs(&packs, &id),
            Err(KernelError::Integrity(ref bad)) if *bad == id
        ));
    }

    // 4. Oversized declared raw_delta_len in COMP_OFS_DELTA_ZSTD
    {
        let dir = TestDir::new("pack-v3-oversized-delta-zstd");
        let packs = dir.path().join("packs");
        fs::create_dir_all(&packs).unwrap();
        let mut delta_payload = Vec::new();
        delta_payload.extend_from_slice(&1u64.to_be_bytes());
        delta_payload.extend_from_slice(&u32::MAX.to_be_bytes());
        delta_payload.extend_from_slice(&valid_zstd);
        let (pack_bytes, idx_bytes) = build_single_entry_pack(
            b"ORDPACK\x03",
            COMP_OFS_DELTA_ZSTD,
            uncompressed_len,
            &delta_payload,
            &id,
        );
        fs::write(packs.join("pack-test.pack"), pack_bytes).unwrap();
        fs::write(packs.join("pack-test.idx"), idx_bytes).unwrap();
        assert!(matches!(
            get_from_packs(&packs, &id),
            Err(KernelError::Integrity(ref bad)) if *bad == id
        ));
    }
}
