use std::fs;
use std::io;

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::{
    get_from_packs, read_exact_vectored_at_with, write_pack, COMP_OFS_DELTA_RAW, COMP_RAW,
    ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN, TRAILER_LEN,
};
use pqvcs_kernel::store::pack_cache::PackCache;

fn make_incompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
    // Deterministic SplitMix64 stream: fast to generate even at 5 MiB and incompressible under LZ4.
    let mut state = seed;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

fn push_varint(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_single_entry_pack_and_idx(
    packs_dir: &std::path::Path,
    name: &str,
    id: &ObjectId,
    comp: u8,
    hdr_lens: (u32, u32),
    idx_lens: (u32, u32),
    payload: &[u8],
) -> std::path::PathBuf {
    let (hdr_uncompressed, hdr_stored) = hdr_lens;
    let (idx_uncompressed, idx_stored) = idx_lens;
    fs::create_dir_all(packs_dir).unwrap();
    let mut pack_buf = Vec::with_capacity(
        HEADER_LEN + ENTRY_HEADER_LEN + payload.len() + ENTRY_CRC_LEN + TRAILER_LEN,
    );
    let mut pack_hdr = [0u8; HEADER_LEN];
    pack_hdr[..8].copy_from_slice(b"ORDPACK\x02");
    pack_hdr[8] = 1; // SHA-384
    pack_hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    pack_buf.extend_from_slice(&pack_hdr);

    let entry_offset = pack_buf.len() as u64;
    let mut entry_hdr = [0u8; ENTRY_HEADER_LEN];
    entry_hdr[0] = comp;
    entry_hdr[1..5].copy_from_slice(&hdr_uncompressed.to_be_bytes());
    entry_hdr[5..9].copy_from_slice(&hdr_stored.to_be_bytes());
    let entry_crc = crc32c::crc32c_append(crc32c::crc32c(&entry_hdr), payload);
    pack_buf.extend_from_slice(&entry_hdr);
    pack_buf.extend_from_slice(payload);
    pack_buf.extend_from_slice(&entry_crc.to_be_bytes());
    let pack_crc = crc32c::crc32c(&pack_buf);
    pack_buf.extend_from_slice(&pack_crc.to_be_bytes());
    let pack_path = packs_dir.join(format!("{name}.pack"));
    fs::write(&pack_path, &pack_buf).unwrap();

    let mut idx_buf = Vec::new();
    let mut idx_hdr = [0u8; HEADER_LEN];
    idx_hdr[..8].copy_from_slice(b"ORDPIDX\x01");
    idx_hdr[8] = 1; // SHA-384
    idx_hdr[9] = 48;
    idx_hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    idx_buf.extend_from_slice(&idx_hdr);
    idx_buf.extend_from_slice(id.digest());
    idx_buf.extend_from_slice(&entry_offset.to_be_bytes());
    idx_buf.extend_from_slice(&idx_stored.to_be_bytes());
    idx_buf.extend_from_slice(&idx_uncompressed.to_be_bytes());
    let idx_crc = crc32c::crc32c(&idx_buf);
    idx_buf.extend_from_slice(&idx_crc.to_be_bytes());
    fs::write(packs_dir.join(format!("{name}.idx")), &idx_buf).unwrap();

    pack_path
}

#[test]
fn comp_raw_above_4kib_and_4mib_round_trip() {
    let dir = TestDir::new("pack-raw-large-roundtrip");
    let packs = dir.path().join("packs");

    let raw_64k = make_incompressible_bytes(64 * 1024, 0x1111);
    let id_64k = ObjectId::of_encoded(HashAlgorithm::Sha384, &raw_64k);

    let raw_5m = make_incompressible_bytes(5 * 1024 * 1024, 0x2222);
    let id_5m = ObjectId::of_encoded(HashAlgorithm::Sha384, &raw_5m);

    // Include a compressible entry to verify scratch reuse remains intact before and after >4 MiB reads.
    let lz4_obj = Blob {
        content: vec![b'C'; 32 * 1024],
    }
    .encode()
    .unwrap();
    let id_lz4 = ObjectId::of_encoded(HashAlgorithm::Sha384, &lz4_obj);

    let summary = write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![
            (id_64k.clone(), raw_64k.clone()),
            (id_5m.clone(), raw_5m.clone()),
            (id_lz4.clone(), lz4_obj.clone()),
        ],
    )
    .unwrap();

    // Confirm both incompressible objects were encoded as COMP_RAW.
    let pack_bytes = fs::read(&summary.pack_path).unwrap();
    let body_len = pack_bytes.len() - TRAILER_LEN;
    let mut pos = HEADER_LEN;
    let mut raw_sizes = Vec::new();
    while pos < body_len {
        let comp = pack_bytes[pos];
        let stored_len =
            u32::from_be_bytes(pack_bytes[pos + 5..pos + 9].try_into().unwrap()) as usize;
        if comp == COMP_RAW {
            raw_sizes.push(stored_len);
        }
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
    }
    assert_eq!(pos, body_len);
    assert!(raw_sizes.contains(&raw_64k.len()));
    assert!(raw_sizes.contains(&raw_5m.len()));

    let cache = PackCache::new(packs.clone());
    assert_eq!(
        get_from_packs(&packs, &id_lz4).unwrap(),
        Some(lz4_obj.clone())
    );
    assert_eq!(
        get_from_packs(&packs, &id_64k).unwrap(),
        Some(raw_64k.clone())
    );
    assert_eq!(
        get_from_packs(&packs, &id_5m).unwrap(),
        Some(raw_5m.clone())
    );
    assert_eq!(
        get_from_packs(&packs, &id_lz4).unwrap(),
        Some(lz4_obj.clone())
    );

    assert_eq!(cache.get(&id_64k).unwrap(), Some(raw_64k));
    assert_eq!(cache.get(&id_5m).unwrap(), Some(raw_5m));
    assert_eq!(cache.get(&id_lz4).unwrap(), Some(lz4_obj));
}

#[test]
fn comp_raw_above_4kib_and_4mib_crc_corruption_rejected() {
    for (label, len, seed) in [
        ("64k", 64 * 1024usize, 0x3333u64),
        ("5m", 5 * 1024 * 1024usize, 0x4444u64),
    ] {
        let dir = TestDir::new(&format!("pack-raw-crc-{label}"));
        let packs = dir.path().join("packs");
        let payload = make_incompressible_bytes(len, seed);
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &payload);
        let len_u32 = u32::try_from(len).unwrap();
        let pack_path = write_single_entry_pack_and_idx(
            &packs,
            "pack-crc",
            &id,
            COMP_RAW,
            (len_u32, len_u32),
            (len_u32, len_u32),
            &payload,
        );
        let original = fs::read(&pack_path).unwrap();

        // 1. Corrupt entry CRC32C while recomputing pack trailer CRC32C.
        let mut bad_crc = original.clone();
        let crc_pos = HEADER_LEN + ENTRY_HEADER_LEN + len;
        bad_crc[crc_pos] ^= 0x01;
        let body_end = bad_crc.len() - TRAILER_LEN;
        let file_crc = crc32c::crc32c(&bad_crc[..body_end]);
        bad_crc[body_end..].copy_from_slice(&file_crc.to_be_bytes());
        fs::write(&pack_path, &bad_crc).unwrap();
        assert!(
            matches!(get_from_packs(&packs, &id), Err(KernelError::Integrity(ref got)) if *got == id),
            "expected Integrity error on corrupt entry CRC for {label}"
        );

        // 2. Corrupt payload byte while recomputing pack trailer CRC32C.
        let mut bad_payload = original;
        bad_payload[HEADER_LEN + ENTRY_HEADER_LEN + len / 2] ^= 0x80;
        let file_crc = crc32c::crc32c(&bad_payload[..body_end]);
        bad_payload[body_end..].copy_from_slice(&file_crc.to_be_bytes());
        fs::write(&pack_path, &bad_payload).unwrap();
        assert!(
            matches!(get_from_packs(&packs, &id), Err(KernelError::Integrity(ref got)) if *got == id),
            "expected Integrity error on corrupt payload for {label}"
        );
    }
}

#[test]
fn comp_raw_above_4kib_and_4mib_truncated_frame_rejected() {
    for (label, len, seed) in [
        ("64k", 64 * 1024usize, 0x5555u64),
        ("5m", 5 * 1024 * 1024usize, 0x6666u64),
    ] {
        let dir = TestDir::new(&format!("pack-raw-trunc-{label}"));
        let packs = dir.path().join("packs");
        let payload = make_incompressible_bytes(len, seed);
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &payload);
        let len_u32 = u32::try_from(len).unwrap();
        let pack_path = write_single_entry_pack_and_idx(
            &packs,
            "pack-trunc",
            &id,
            COMP_RAW,
            (len_u32, len_u32),
            (len_u32, len_u32),
            &payload,
        );
        let original = fs::read(&pack_path).unwrap();

        // Truncate mid-payload.
        fs::write(
            &pack_path,
            &original[..HEADER_LEN + ENTRY_HEADER_LEN + len / 2],
        )
        .unwrap();
        assert!(
            matches!(get_from_packs(&packs, &id), Err(KernelError::Integrity(ref got)) if *got == id),
            "expected Integrity error on mid-payload truncation for {label}"
        );

        // Truncate inside the 4-byte entry CRC trailer.
        fs::write(
            &pack_path,
            &original[..HEADER_LEN + ENTRY_HEADER_LEN + len + 2],
        )
        .unwrap();
        assert!(
            matches!(get_from_packs(&packs, &id), Err(KernelError::Integrity(ref got)) if *got == id),
            "expected Integrity error on CRC truncation for {label}"
        );
    }
}

#[test]
fn comp_raw_above_4kib_and_4mib_header_mismatch_rejected() {
    for (label, len, seed) in [
        ("64k", 64 * 1024usize, 0x7777u64),
        ("5m", 5 * 1024 * 1024usize, 0x8888u64),
    ] {
        let dir = TestDir::new(&format!("pack-raw-hdr-mismatch-{label}"));
        let packs = dir.path().join("packs");
        let payload = make_incompressible_bytes(len, seed);
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &payload);
        let len_u32 = u32::try_from(len).unwrap();

        // Index advertises stored_len == uncompressed_len == len (taking the direct preadv path),
        // while the on-disk entry header disagrees on uncompressed_len with a valid entry CRC.
        write_single_entry_pack_and_idx(
            &packs,
            "pack-mismatch",
            &id,
            COMP_RAW,
            (len_u32 + 1, len_u32),
            (len_u32, len_u32),
            &payload,
        );

        assert!(
            matches!(get_from_packs(&packs, &id), Err(KernelError::Integrity(ref got)) if *got == id),
            "expected Integrity error on header length mismatch for {label}"
        );
    }
}

#[test]
fn direct_path_decodes_non_raw_when_stored_equals_uncompressed() {
    let dir = TestDir::new("pack-direct-non-raw");
    let packs = dir.path().join("packs");
    fs::create_dir_all(&packs).unwrap();

    // Build a 5000-byte base and a 5000-byte COMP_OFS_DELTA_RAW target whose
    // stored payload length (8-byte rel_offset + delta bytes) equals 5000 exactly,
    // exercising the direct preadv path's non-raw fallback.
    let base = vec![b'B'; 5000];
    let mut target = vec![b'B'; 100];
    target.extend(make_incompressible_bytes(4900, 0x9999));
    assert_eq!(target.len(), 5000);
    let target_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &target);

    let mut delta = Vec::new();
    push_varint(&mut delta, base.len()); // 2 bytes
    push_varint(&mut delta, target.len()); // 2 bytes
                                           // COPY(offset=0, len=100): 2 bytes
    delta.push(0x80 | 0x10);
    delta.push(100);
    // 38 literal chunks of 127 bytes (4826 bytes -> 4864 delta bytes)
    let mut cursor = 100usize;
    for _ in 0..38 {
        delta.push(127);
        delta.extend_from_slice(&target[cursor..cursor + 127]);
        cursor += 127;
    }
    // 1 literal chunk of 27 bytes (28 delta bytes)
    delta.push(27);
    delta.extend_from_slice(&target[cursor..cursor + 27]);
    cursor += 27;
    // 47 literal chunks of 1 byte (94 delta bytes)
    for _ in 0..47 {
        delta.push(1);
        delta.push(target[cursor]);
        cursor += 1;
    }
    assert_eq!(cursor, target.len());
    assert_eq!(8 + delta.len(), target.len());

    let mut pack_buf = Vec::new();
    let mut pack_hdr = [0u8; HEADER_LEN];
    pack_hdr[..8].copy_from_slice(b"ORDPACK\x02");
    pack_hdr[8] = 1; // SHA-384
    pack_hdr[12..16].copy_from_slice(&2u32.to_be_bytes());
    pack_buf.extend_from_slice(&pack_hdr);

    // Entry 0: COMP_RAW base
    let base_offset = pack_buf.len() as u64;
    let base_len_u32 = u32::try_from(base.len()).unwrap();
    let mut hdr0 = [0u8; ENTRY_HEADER_LEN];
    hdr0[0] = COMP_RAW;
    hdr0[1..5].copy_from_slice(&base_len_u32.to_be_bytes());
    hdr0[5..9].copy_from_slice(&base_len_u32.to_be_bytes());
    let crc0 = crc32c::crc32c_append(crc32c::crc32c(&hdr0), &base);
    pack_buf.extend_from_slice(&hdr0);
    pack_buf.extend_from_slice(&base);
    pack_buf.extend_from_slice(&crc0.to_be_bytes());

    // Entry 1: COMP_OFS_DELTA_RAW with stored_len == uncompressed_len == 5000
    let delta_offset = pack_buf.len() as u64;
    let rel_offset = delta_offset - base_offset;
    let mut delta_payload = Vec::with_capacity(8 + delta.len());
    delta_payload.extend_from_slice(&rel_offset.to_be_bytes());
    delta_payload.extend_from_slice(&delta);
    assert_eq!(delta_payload.len(), target.len());
    let delta_len_u32 = u32::try_from(delta_payload.len()).unwrap();
    let mut hdr1 = [0u8; ENTRY_HEADER_LEN];
    hdr1[0] = COMP_OFS_DELTA_RAW;
    hdr1[1..5].copy_from_slice(&delta_len_u32.to_be_bytes());
    hdr1[5..9].copy_from_slice(&delta_len_u32.to_be_bytes());
    let crc1 = crc32c::crc32c_append(crc32c::crc32c(&hdr1), &delta_payload);
    pack_buf.extend_from_slice(&hdr1);
    pack_buf.extend_from_slice(&delta_payload);
    pack_buf.extend_from_slice(&crc1.to_be_bytes());

    let pack_crc = crc32c::crc32c(&pack_buf);
    pack_buf.extend_from_slice(&pack_crc.to_be_bytes());
    fs::write(packs.join("pack-nonraw.pack"), &pack_buf).unwrap();

    let mut idx_buf = Vec::new();
    let mut idx_hdr = [0u8; HEADER_LEN];
    idx_hdr[..8].copy_from_slice(b"ORDPIDX\x01");
    idx_hdr[8] = 1;
    idx_hdr[9] = 48;
    idx_hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    idx_buf.extend_from_slice(&idx_hdr);
    idx_buf.extend_from_slice(target_id.digest());
    idx_buf.extend_from_slice(&delta_offset.to_be_bytes());
    idx_buf.extend_from_slice(&delta_len_u32.to_be_bytes());
    idx_buf.extend_from_slice(&delta_len_u32.to_be_bytes());
    let idx_crc = crc32c::crc32c(&idx_buf);
    idx_buf.extend_from_slice(&idx_crc.to_be_bytes());
    fs::write(packs.join("pack-nonraw.idx"), &idx_buf).unwrap();

    assert_eq!(get_from_packs(&packs, &target_id).unwrap(), Some(target));
}

#[test]
fn uncached_ancestor_comp_raw_boundary_and_large_round_trip() {
    // 4085-byte COMP_RAW ancestor has frame_len = 9 + 4085 + 4 = 4098 > 4096,
    // so the 4-byte entry CRC straddles the 4 KiB speculative stack read boundary.
    // 8192-byte COMP_RAW ancestor exercises the standard multi-page direct tail read.
    for (label, base_len, seed) in [
        ("straddle-4085", 4085usize, 0xA1A1u64),
        ("8k", 8192, 0xB2B2),
    ] {
        let dir = TestDir::new(&format!("pack-ancestor-raw-{label}"));
        let packs = dir.path().join("packs");
        fs::create_dir_all(&packs).unwrap();

        let base = make_incompressible_bytes(base_len, seed);
        let mut child = base.clone();
        child.extend_from_slice(b"-child-suffix");
        let child_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &child);

        let mut delta = Vec::new();
        push_varint(&mut delta, base.len());
        push_varint(&mut delta, child.len());
        // COPY(offset=0, len=base_len) using 2-byte little-endian size (0x10 | 0x20)
        let len_le = u16::try_from(base_len).unwrap().to_le_bytes();
        delta.push(0x80 | 0x10 | 0x20);
        delta.extend_from_slice(&len_le);
        // INSERT "-child-suffix" (13 bytes)
        let suffix = b"-child-suffix";
        delta.push(u8::try_from(suffix.len()).unwrap());
        delta.extend_from_slice(suffix);

        let mut pack_buf = Vec::new();
        let mut pack_hdr = [0u8; HEADER_LEN];
        pack_hdr[..8].copy_from_slice(b"ORDPACK\x02");
        pack_hdr[8] = 1;
        pack_hdr[12..16].copy_from_slice(&2u32.to_be_bytes());
        pack_buf.extend_from_slice(&pack_hdr);

        // Entry 0: COMP_RAW base
        let base_offset = pack_buf.len() as u64;
        let base_len_u32 = u32::try_from(base.len()).unwrap();
        let mut hdr0 = [0u8; ENTRY_HEADER_LEN];
        hdr0[0] = COMP_RAW;
        hdr0[1..5].copy_from_slice(&base_len_u32.to_be_bytes());
        hdr0[5..9].copy_from_slice(&base_len_u32.to_be_bytes());
        let crc0 = crc32c::crc32c_append(crc32c::crc32c(&hdr0), &base);
        pack_buf.extend_from_slice(&hdr0);
        pack_buf.extend_from_slice(&base);
        pack_buf.extend_from_slice(&crc0.to_be_bytes());

        // Entry 1: COMP_OFS_DELTA_RAW child referencing base
        let child_offset = pack_buf.len() as u64;
        let rel_offset = child_offset - base_offset;
        let mut delta_payload = Vec::with_capacity(8 + delta.len());
        delta_payload.extend_from_slice(&rel_offset.to_be_bytes());
        delta_payload.extend_from_slice(&delta);
        let child_stored_u32 = u32::try_from(delta_payload.len()).unwrap();
        let child_uncomp_u32 = u32::try_from(child.len()).unwrap();
        let mut hdr1 = [0u8; ENTRY_HEADER_LEN];
        hdr1[0] = COMP_OFS_DELTA_RAW;
        hdr1[1..5].copy_from_slice(&child_uncomp_u32.to_be_bytes());
        hdr1[5..9].copy_from_slice(&child_stored_u32.to_be_bytes());
        let crc1 = crc32c::crc32c_append(crc32c::crc32c(&hdr1), &delta_payload);
        pack_buf.extend_from_slice(&hdr1);
        pack_buf.extend_from_slice(&delta_payload);
        pack_buf.extend_from_slice(&crc1.to_be_bytes());

        let pack_crc = crc32c::crc32c(&pack_buf);
        pack_buf.extend_from_slice(&pack_crc.to_be_bytes());
        fs::write(packs.join("pack-ancestor.pack"), &pack_buf).unwrap();

        let mut idx_buf = Vec::new();
        let mut idx_hdr = [0u8; HEADER_LEN];
        idx_hdr[..8].copy_from_slice(b"ORDPIDX\x01");
        idx_hdr[8] = 1;
        idx_hdr[9] = 48;
        idx_hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
        idx_buf.extend_from_slice(&idx_hdr);
        idx_buf.extend_from_slice(child_id.digest());
        idx_buf.extend_from_slice(&child_offset.to_be_bytes());
        idx_buf.extend_from_slice(&child_stored_u32.to_be_bytes());
        idx_buf.extend_from_slice(&child_uncomp_u32.to_be_bytes());
        let idx_crc = crc32c::crc32c(&idx_buf);
        idx_buf.extend_from_slice(&idx_crc.to_be_bytes());
        fs::write(packs.join("pack-ancestor.idx"), &idx_buf).unwrap();

        assert_eq!(get_from_packs(&packs, &child_id).unwrap(), Some(child));
    }
}

#[test]
fn read_exact_vectored_at_with_retries_short_reads_interrupted_and_eof() {
    let source: Vec<u8> = (0..29u8).collect();
    let mut header = [0u8; ENTRY_HEADER_LEN];
    let mut payload = [0u8; 16];
    let mut crc = [0u8; ENTRY_CRC_LEN];

    // Step sizes intentionally straddle the 9-byte header and 16-byte payload boundaries
    // and interleave Interrupted errors.
    let plan: &[io::Result<usize>] = &[
        Ok(4),
        Err(io::Error::from(io::ErrorKind::Interrupted)),
        Ok(7), // crosses header (9) -> payload (+2)
        Ok(13),
        Err(io::Error::from(io::ErrorKind::Interrupted)),
        Ok(3), // crosses payload (25) -> crc (+2)
        Ok(2), // completes crc (29)
    ];
    let mut step = 0usize;
    let base_offset = 100u64;

    read_exact_vectored_at_with(
        [&mut header[..], &mut payload[..], &mut crc[..]],
        base_offset,
        |iov, off| {
            let entry = &plan[step];
            step += 1;
            match entry {
                Ok(want) => {
                    let mut pos = usize::try_from(off - base_offset).unwrap();
                    let mut left = *want;
                    for slice in iov.iter_mut() {
                        if left == 0 {
                            break;
                        }
                        let take = left.min(slice.len());
                        slice[..take].copy_from_slice(&source[pos..pos + take]);
                        pos += take;
                        left -= take;
                    }
                    assert_eq!(left, 0);
                    Ok(*want)
                }
                Err(e) => Err(io::Error::from(e.kind())),
            }
        },
    )
    .unwrap();

    assert_eq!(&header[..], &source[..9]);
    assert_eq!(&payload[..], &source[9..25]);
    assert_eq!(&crc[..], &source[25..29]);
    assert_eq!(step, plan.len());

    // Empty middle slice is skipped cleanly.
    let mut h2 = [0u8; 4];
    let mut empty: [u8; 0] = [];
    let mut c2 = [0u8; 4];
    read_exact_vectored_at_with([&mut h2[..], &mut empty[..], &mut c2[..]], 0, |iov, off| {
        let mut pos = usize::try_from(off).unwrap();
        let mut wrote = 0usize;
        for slice in iov.iter_mut() {
            let take = slice.len();
            slice.copy_from_slice(&source[pos..pos + take]);
            pos += take;
            wrote += take;
        }
        Ok(wrote)
    })
    .unwrap();
    assert_eq!(&h2[..], &source[..4]);
    assert_eq!(&c2[..], &source[4..8]);

    // Premature EOF returns UnexpectedEof.
    let mut eof_a = [0u8; 4];
    let mut eof_b = [0u8; 4];
    let mut calls = 0usize;
    let err = read_exact_vectored_at_with([&mut eof_a[..], &mut eof_b[..]], 0, |iov, _| {
        calls += 1;
        if calls == 1 {
            iov[0][..3].copy_from_slice(&[1, 2, 3]);
            Ok(3)
        } else {
            Ok(0)
        }
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // Over-read beyond total buffer length returns InvalidData without panicking.
    let mut over_a = [0u8; 4];
    let err = read_exact_vectored_at_with([&mut over_a[..]], 0, |_, _| Ok(8)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}
