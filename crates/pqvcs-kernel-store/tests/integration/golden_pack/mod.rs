//! Golden vectors for draft v1/v2/v3 packfiles (`.pack`), sorted indexes (`.idx`),
//! and custom LEB128 byte-delta streams (`vectors/pack/`).
//!
//! Every vector is verified against BOTH:
//! - the independent reference decoder in `tests/integration/reference/pack.rs`
//!   (written directly from `docs/m2/format.md` Section 10 without calling
//!   `pqvcs_kernel` or `pqvcs_kernel_store`), and
//! - the production `pqvcs_kernel_store` crate (`FsStore` + `write_pack_stream` /
//!   `write_v2_pack_stream` / `write_v1_pack`).

#[cfg(debug_assertions)]
mod generate;

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::pack::write_pack_stream;
#[cfg(debug_assertions)]
use pqvcs_kernel_store::pack::{write_v1_pack, write_v2_pack_stream};
use pqvcs_kernel_store::FsStore;

use crate::reference::pack::{
    self as ref_pack, PackAlg, PackDecodeError, COMP_LZ4, COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW,
    COMP_OFS_DELTA_ZSTD, COMP_RAW, COMP_ZSTD, ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN,
    MAX_DELTA_CHAIN_DEPTH, MAX_OBJECT_LEN, TRAILER_LEN,
};
use crate::test_dir::TestDir;
use crate::vector_file::{be_u64, parse, Case};

const PACK_V1: &str = include_str!("../../../../pqvcs-kernel/vectors/pack/pack-v1.txt");
const PACK_V2: &str = include_str!("../../../../pqvcs-kernel/vectors/pack/pack-v2.txt");
const PACK_V3: &str = include_str!("../../../../pqvcs-kernel/vectors/pack/pack-v3.txt");
const DELTA: &str = include_str!("../../../../pqvcs-kernel/vectors/pack/delta.txt");

fn parse_alg(bytes: &[u8]) -> (HashAlgorithm, PackAlg) {
    match bytes {
        b"sha384" => (HashAlgorithm::Sha384, PackAlg::Sha384),
        b"sha512" => (HashAlgorithm::Sha512, PackAlg::Sha512),
        other => panic!("unexpected algorithm: {:?}", std::str::from_utf8(other)),
    }
}

/// Rewrites the 1-byte pack version at byte 7 of `pack` and updates the 4-byte
/// file-level CRC32C trailer.
fn rewrite_pack_version(pack: &[u8], version: u8) -> Vec<u8> {
    let mut out = pack.to_vec();
    out[7] = version;
    let body_end = out.len() - TRAILER_LEN;
    let crc = crc32c::crc32c(&out[..body_end]);
    out[body_end..].copy_from_slice(&crc.to_be_bytes());
    out
}

/// Builds a minimal 2-entry v2 `.pack` and `.idx` wrapping a single raw base
/// entry and a `COMP_OFS_DELTA_RAW` entry carrying `delta`, so `FsStore::get`
/// exercises the kernel's production delta decoder on any standalone delta.
fn build_delta_wrapper_pack(
    base: &[u8],
    delta: &[u8],
    target_id: &ObjectId,
    declared_uncompressed_len: u32,
) -> (Vec<u8>, Vec<u8>) {
    let mut pack = Vec::new();
    let mut pack_hdr = [0u8; HEADER_LEN];
    pack_hdr[..8].copy_from_slice(ref_pack::PACK_MAGIC_V2);
    pack_hdr[8] = PackAlg::Sha384.id_byte();
    pack_hdr[12..16].copy_from_slice(&2u32.to_be_bytes());
    pack.extend_from_slice(&pack_hdr);

    // Entry 0: COMP_RAW base
    let base_offset = pack.len() as u64;
    let base_len = u32::try_from(base.len()).unwrap();
    let mut hdr0 = [0u8; ENTRY_HEADER_LEN];
    hdr0[0] = COMP_RAW;
    hdr0[1..5].copy_from_slice(&base_len.to_be_bytes());
    hdr0[5..9].copy_from_slice(&base_len.to_be_bytes());
    let mut crc0 = crc32c::crc32c(&hdr0);
    crc0 = crc32c::crc32c_append(crc0, base);
    pack.extend_from_slice(&hdr0);
    pack.extend_from_slice(base);
    pack.extend_from_slice(&crc0.to_be_bytes());

    // Entry 1: COMP_OFS_DELTA_RAW pointing to entry 0
    let delta_offset = pack.len() as u64;
    let rel_offset = delta_offset - base_offset;
    let mut payload = Vec::with_capacity(8 + delta.len());
    payload.extend_from_slice(&rel_offset.to_be_bytes());
    payload.extend_from_slice(delta);
    let stored_len = u32::try_from(payload.len()).unwrap();
    let mut hdr1 = [0u8; ENTRY_HEADER_LEN];
    hdr1[0] = COMP_OFS_DELTA_RAW;
    hdr1[1..5].copy_from_slice(&declared_uncompressed_len.to_be_bytes());
    hdr1[5..9].copy_from_slice(&stored_len.to_be_bytes());
    let mut crc1 = crc32c::crc32c(&hdr1);
    crc1 = crc32c::crc32c_append(crc1, &payload);
    pack.extend_from_slice(&hdr1);
    pack.extend_from_slice(&payload);
    pack.extend_from_slice(&crc1.to_be_bytes());

    let pack_crc = crc32c::crc32c(&pack);
    pack.extend_from_slice(&pack_crc.to_be_bytes());

    // 1-entry .idx pointing target_id to entry 1
    let mut idx = Vec::new();
    let mut idx_hdr = [0u8; HEADER_LEN];
    idx_hdr[..8].copy_from_slice(ref_pack::IDX_MAGIC);
    idx_hdr[8] = PackAlg::Sha384.id_byte();
    idx_hdr[9] = 48;
    idx_hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    idx.extend_from_slice(&idx_hdr);
    idx.extend_from_slice(target_id.digest());
    idx.extend_from_slice(&delta_offset.to_be_bytes());
    idx.extend_from_slice(&stored_len.to_be_bytes());
    idx.extend_from_slice(&declared_uncompressed_len.to_be_bytes());
    let idx_crc = crc32c::crc32c(&idx);
    idx.extend_from_slice(&idx_crc.to_be_bytes());

    (pack, idx)
}

fn verify_pack_case(case: &Case, expected_version: u8) {
    let (k_alg, r_alg) = parse_alg(case.one("alg"));
    let pack_name = std::str::from_utf8(case.one("pack_name")).unwrap();
    let pack_bytes = case.one("pack");
    let idx_bytes = case.one("idx");
    let digests = case.all("obj_digest");
    let objs = case.all("obj_bytes");
    assert_eq!(digests.len(), objs.len(), "{}: object count", case.id);
    assert!(!digests.is_empty(), "{}: empty case", case.id);

    // 1. Independent reference decoder
    let r_idx = ref_pack::parse_idx(idx_bytes).unwrap_or_else(|e| {
        panic!("{}: reference parse_idx failed: {e:?}", case.id);
    });
    assert_eq!(r_idx.alg, r_alg, "{}: idx alg", case.id);
    assert_eq!(r_idx.records.len(), digests.len(), "{}: idx count", case.id);

    let r_pack = ref_pack::parse_pack(pack_bytes).unwrap_or_else(|e| {
        panic!("{}: reference parse_pack failed: {e:?}", case.id);
    });
    assert_eq!(r_pack.version, expected_version, "{}: version", case.id);
    assert_eq!(r_pack.alg, r_alg, "{}: pack alg", case.id);
    assert_eq!(
        usize::try_from(r_pack.object_count).unwrap(),
        digests.len(),
        "{}: pack object_count",
        case.id
    );
    assert_eq!(r_pack.pack_stem(), pack_name, "{}: pack_name", case.id);

    let scanned = r_pack.scan_entry_headers().unwrap();
    assert_eq!(scanned.len(), digests.len(), "{}: scanned entries", case.id);

    for (digest, expected_obj) in digests.iter().zip(&objs) {
        let rec = r_idx
            .lookup(digest)
            .unwrap_or_else(|| panic!("{}: reference idx lookup miss", case.id));
        let got = r_pack
            .read_object(r_idx.alg, rec)
            .unwrap_or_else(|e| panic!("{}: reference read_object failed: {e:?}", case.id));
        assert_eq!(
            got.as_slice(),
            *expected_obj,
            "{}: reference bytes",
            case.id
        );
    }

    // 2. Kernel reader (FsStore)
    let dir = TestDir::new(&format!("golden-pack-read-{}", case.id));
    let packs_dir = dir.path().join("objects/packs");
    fs::create_dir_all(&packs_dir).unwrap();
    fs::write(packs_dir.join(format!("{pack_name}.pack")), pack_bytes).unwrap();
    fs::write(packs_dir.join(format!("{pack_name}.idx")), idx_bytes).unwrap();

    let store = FsStore::new(dir.path(), k_alg);
    let infos = store.list_packs().unwrap();
    assert_eq!(infos.len(), 1, "{}: list_packs", case.id);
    assert_eq!(infos[0].format_version, expected_version);
    assert_eq!(infos[0].alg, k_alg);
    assert_eq!(infos[0].object_count, digests.len() as u64);

    for (digest, expected_obj) in digests.iter().zip(&objs) {
        let id = ObjectId::from_digest(k_alg, digest).unwrap();
        assert!(store.contains(&id).unwrap(), "{}: kernel contains", case.id);
        assert_eq!(
            store.get(&id).unwrap().as_slice(),
            *expected_obj,
            "{}: kernel get",
            case.id
        );
    }

    // 3. Kernel writer check
    let write_dir = TestDir::new(&format!("golden-pack-write-{}", case.id));
    let write_packs = write_dir.path().join("packs");
    let mut ids = Vec::with_capacity(digests.len());
    let mut map = HashMap::with_capacity(digests.len());
    for (digest, obj) in digests.iter().zip(&objs) {
        let id = ObjectId::from_digest(k_alg, digest).unwrap();
        ids.push(id.clone());
        map.insert(id, obj.to_vec());
    }

    match expected_version {
        3 => {
            // For v3 (Zstd), verify reference-decoder round-trip, version header,
            // and expected `comp` modes without asserting exact compressed bytes
            // so future libzstd encoder updates do not cause spurious failures.
            let summary = write_pack_stream(&write_packs, k_alg, ids, |id| {
                Ok(map.get(id).unwrap().clone())
            })
            .unwrap();
            let written_pack = fs::read(&summary.pack_path).unwrap();
            let written_idx = fs::read(&summary.idx_path).unwrap();
            let written_stem = summary.pack_path.file_stem().unwrap().to_str().unwrap();

            let rw_pack = ref_pack::parse_pack(&written_pack).unwrap_or_else(|e| {
                panic!(
                    "{}: reference parse_pack on fresh v3 failed: {e:?}",
                    case.id
                );
            });
            assert_eq!(rw_pack.version, 3, "{}: fresh v3 version", case.id);
            assert_eq!(rw_pack.alg, r_alg, "{}: fresh v3 alg", case.id);
            assert_eq!(
                usize::try_from(rw_pack.object_count).unwrap(),
                digests.len(),
                "{}: fresh v3 object_count",
                case.id
            );
            assert_eq!(
                rw_pack.pack_stem(),
                written_stem,
                "{}: fresh v3 pack_stem",
                case.id
            );

            let rw_idx = ref_pack::parse_idx(&written_idx).unwrap_or_else(|e| {
                panic!("{}: reference parse_idx on fresh v3 failed: {e:?}", case.id);
            });
            assert_eq!(rw_idx.alg, r_alg, "{}: fresh v3 idx alg", case.id);
            assert_eq!(
                rw_idx.records.len(),
                digests.len(),
                "{}: fresh v3 idx count",
                case.id
            );

            let expected_modes: Vec<u8> = scanned.iter().map(|&(_, comp, _, _)| comp).collect();
            let written_modes: Vec<u8> = rw_pack
                .scan_entry_headers()
                .unwrap()
                .iter()
                .map(|&(_, comp, _, _)| comp)
                .collect();
            assert_eq!(
                written_modes, expected_modes,
                "{}: fresh v3 comp modes",
                case.id
            );

            for (digest, expected_obj) in digests.iter().zip(&objs) {
                let rec = rw_idx
                    .lookup(digest)
                    .unwrap_or_else(|| panic!("{}: fresh v3 idx lookup miss", case.id));
                let got = rw_pack.read_object(rw_idx.alg, rec).unwrap_or_else(|e| {
                    panic!("{}: fresh v3 reference read_object failed: {e:?}", case.id)
                });
                assert_eq!(
                    got.as_slice(),
                    *expected_obj,
                    "{}: fresh v3 reference bytes",
                    case.id
                );
            }
        }
        2 => {
            #[cfg(debug_assertions)]
            {
                let summary = write_v2_pack_stream(&write_packs, k_alg, ids, |id| {
                    Ok(map.get(id).unwrap().clone())
                })
                .unwrap();
                assert_eq!(
                    summary.pack_path.file_stem().unwrap().to_str().unwrap(),
                    pack_name,
                    "{}: kernel v2 pack_name",
                    case.id
                );
                assert_eq!(
                    fs::read(&summary.pack_path).unwrap().as_slice(),
                    pack_bytes,
                    "{}: kernel v2 pack bytes",
                    case.id
                );
                assert_eq!(
                    fs::read(&summary.idx_path).unwrap().as_slice(),
                    idx_bytes,
                    "{}: kernel v2 idx bytes",
                    case.id
                );
            }
        }
        1 => {
            #[cfg(debug_assertions)]
            {
                let pairs: Vec<(ObjectId, Vec<u8>)> = ids
                    .into_iter()
                    .map(|id| {
                        let b = map.remove(&id).unwrap();
                        (id, b)
                    })
                    .collect();
                let summary = write_v1_pack(&write_packs, k_alg, pairs).unwrap();
                assert_eq!(
                    summary.pack_path.file_stem().unwrap().to_str().unwrap(),
                    pack_name,
                    "{}: kernel v1 pack_name",
                    case.id
                );
                assert_eq!(
                    fs::read(&summary.pack_path).unwrap().as_slice(),
                    pack_bytes,
                    "{}: kernel v1 pack bytes",
                    case.id
                );
                assert_eq!(
                    fs::read(&summary.idx_path).unwrap().as_slice(),
                    idx_bytes,
                    "{}: kernel v1 idx bytes",
                    case.id
                );
            }
        }
        other => panic!("unexpected pack version {other}"),
    }
}

#[test]
fn pack_v1_golden_vectors() {
    let cases = parse(PACK_V1);
    assert!(cases.len() >= 2);
    let mut saw_raw = false;
    let mut saw_lz4 = false;
    let mut saw_sha384 = false;
    let mut saw_sha512 = false;

    for case in &cases {
        verify_pack_case(case, 1);
        let r_pack = ref_pack::parse_pack(case.one("pack")).unwrap();
        match r_pack.alg {
            PackAlg::Sha384 => saw_sha384 = true,
            PackAlg::Sha512 => saw_sha512 = true,
        }
        for (_, comp, _, _) in r_pack.scan_entry_headers().unwrap() {
            match comp {
                COMP_RAW => saw_raw = true,
                COMP_LZ4 => saw_lz4 = true,
                other => panic!("{}: unexpected v1 comp mode {other}", case.id),
            }
        }
    }

    assert!(saw_raw && saw_lz4 && saw_sha384 && saw_sha512);
}

#[test]
fn pack_v2_golden_vectors() {
    let cases = parse(PACK_V2);
    assert!(cases.len() >= 3);
    let mut saw_delta_raw = false;
    let mut saw_delta_lz4 = false;
    let mut saw_chained = false;

    for case in &cases {
        verify_pack_case(case, 2);
        let r_pack = ref_pack::parse_pack(case.one("pack")).unwrap();
        let headers = r_pack.scan_entry_headers().unwrap();
        let mut delta_offsets = HashMap::new();
        for &(offset, comp, _, _) in &headers {
            if comp == COMP_OFS_DELTA_RAW {
                saw_delta_raw = true;
            }
            if comp == COMP_OFS_DELTA_LZ4 {
                saw_delta_lz4 = true;
            }
            if comp == COMP_OFS_DELTA_RAW || comp == COMP_OFS_DELTA_LZ4 {
                let off = usize::try_from(offset).unwrap();
                let rel = u64::from_be_bytes(
                    r_pack.bytes[off + ENTRY_HEADER_LEN..off + ENTRY_HEADER_LEN + 8]
                        .try_into()
                        .unwrap(),
                );
                let base_off = offset - rel;
                delta_offsets.insert(offset, base_off);
            }
        }
        if delta_offsets
            .values()
            .any(|base_off| delta_offsets.contains_key(base_off))
        {
            saw_chained = true;
        }
    }

    assert!(saw_delta_raw, "expected COMP_OFS_DELTA_RAW vector");
    assert!(saw_delta_lz4, "expected COMP_OFS_DELTA_LZ4 vector");
    assert!(saw_chained, "expected chained delta vector (depth >= 2)");
}

#[test]
fn pack_v3_golden_vectors() {
    let cases = parse(PACK_V3);
    assert!(cases.len() >= 4, "expected >= 4 v3 pack cases");
    let mut saw_raw = false;
    let mut saw_zstd = false;
    let mut saw_delta_zstd = false;
    let mut saw_chained = false;
    let mut saw_sha384 = false;
    let mut saw_sha512 = false;

    for case in &cases {
        verify_pack_case(case, 3);
        let r_pack = ref_pack::parse_pack(case.one("pack")).unwrap();
        match r_pack.alg {
            PackAlg::Sha384 => saw_sha384 = true,
            PackAlg::Sha512 => saw_sha512 = true,
        }
        let headers = r_pack.scan_entry_headers().unwrap();
        let mut delta_offsets = HashMap::new();
        for &(offset, comp, _, _) in &headers {
            match comp {
                COMP_RAW => saw_raw = true,
                COMP_ZSTD => saw_zstd = true,
                COMP_OFS_DELTA_ZSTD => saw_delta_zstd = true,
                COMP_OFS_DELTA_RAW | COMP_LZ4 | COMP_OFS_DELTA_LZ4 => {}
                other => panic!("{}: unexpected v3 comp mode {other}", case.id),
            }
            if matches!(
                comp,
                COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_LZ4 | COMP_OFS_DELTA_ZSTD
            ) {
                let off = usize::try_from(offset).unwrap();
                let rel = u64::from_be_bytes(
                    r_pack.bytes[off + ENTRY_HEADER_LEN..off + ENTRY_HEADER_LEN + 8]
                        .try_into()
                        .unwrap(),
                );
                let base_off = offset - rel;
                delta_offsets.insert(offset, base_off);
            }
        }
        if delta_offsets
            .values()
            .any(|base_off| delta_offsets.contains_key(base_off))
        {
            saw_chained = true;
        }
    }

    assert!(saw_raw, "expected COMP_RAW vector in pack-v3.txt");
    assert!(saw_zstd, "expected COMP_ZSTD vector in pack-v3.txt");
    assert!(
        saw_delta_zstd,
        "expected COMP_OFS_DELTA_ZSTD vector in pack-v3.txt"
    );
    assert!(
        saw_chained,
        "expected chained v3 delta vector (depth >= 2) in pack-v3.txt"
    );
    assert!(saw_sha384 && saw_sha512, "expected both sha384 and sha512");
}

#[test]
fn delta_golden_vectors() {
    let cases = parse(DELTA);
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;

    for case in &cases {
        let delta = case.one("delta");
        let base: Vec<u8> = if case.all("base").len() == 1 {
            case.one("base").to_vec()
        } else {
            let len = usize::try_from(be_u64(case.one("base_len"))).unwrap();
            let fill = case.one("fill_byte")[0];
            vec![fill; len]
        };

        if case.all("error").len() == 1 {
            invalid_count += 1;
            let expected_err = std::str::from_utf8(case.one("error")).unwrap();

            // 1. Independent reference decoder must return the exact error kind.
            let got_err = ref_pack::apply_delta(&base, delta, MAX_OBJECT_LEN)
                .expect_err(&format!("{}: expected reference delta error", case.id));
            assert_eq!(
                got_err.as_str(),
                expected_err,
                "{}: reference error kind",
                case.id
            );

            // 2. Kernel must also reject the delta when read from a v2 packfile.
            let dummy_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy-target");
            let (pack_bytes, idx_bytes) = build_delta_wrapper_pack(
                &base,
                delta,
                &dummy_id,
                u32::try_from(base.len()).unwrap(),
            );
            let dir = TestDir::new(&format!("golden-delta-err-{}", case.id));
            let packs_dir = dir.path().join("objects/packs");
            fs::create_dir_all(&packs_dir).unwrap();
            fs::write(packs_dir.join("pack-err.pack"), &pack_bytes).unwrap();
            fs::write(packs_dir.join("pack-err.idx"), &idx_bytes).unwrap();
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            assert!(
                matches!(store.get(&dummy_id), Err(KernelError::Integrity(_))),
                "{}: kernel must reject malformed delta",
                case.id
            );
        } else {
            valid_count += 1;
            let expected_target: Vec<u8> = if case.all("target").len() == 1 {
                case.one("target").to_vec()
            } else {
                base.clone()
            };

            // 1. Independent reference decoder
            let got = ref_pack::apply_delta(&base, delta, MAX_OBJECT_LEN)
                .unwrap_or_else(|e| panic!("{}: reference apply_delta failed: {e:?}", case.id));
            assert_eq!(got, expected_target, "{}: reference target", case.id);

            // 2. Kernel via 2-entry v2 packfile
            let target_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &expected_target);
            let (pack_bytes, idx_bytes) = build_delta_wrapper_pack(
                &base,
                delta,
                &target_id,
                u32::try_from(expected_target.len()).unwrap(),
            );
            let dir = TestDir::new(&format!("golden-delta-ok-{}", case.id));
            let packs_dir = dir.path().join("objects/packs");
            fs::create_dir_all(&packs_dir).unwrap();
            fs::write(packs_dir.join("pack-ok.pack"), &pack_bytes).unwrap();
            fs::write(packs_dir.join("pack-ok.idx"), &idx_bytes).unwrap();
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            assert_eq!(
                store.get(&target_id).unwrap(),
                expected_target,
                "{}: kernel delta target",
                case.id
            );
        }
    }

    assert!(valid_count >= 3, "expected >= 3 valid delta vectors");
    assert!(invalid_count >= 7, "expected >= 7 malformed delta vectors");
}

#[test]
fn pack_and_idx_negative_validation_matches_reference() {
    let cases = parse(PACK_V2);
    let base_case = cases
        .iter()
        .find(|c| c.id == "v2-sha384-delta-raw")
        .expect("v2-sha384-delta-raw case");
    let valid_pack = base_case.one("pack");
    let valid_idx = base_case.one("idx");
    let first_digest = base_case.all("obj_digest")[0];
    let first_id = ObjectId::from_digest(HashAlgorithm::Sha384, first_digest).unwrap();

    // Helper to assert kernel rejects a crafted (pack, idx) pair.
    let assert_kernel_rejects = |tag: &str, pack: &[u8], idx: &[u8], id: &ObjectId| {
        let dir = TestDir::new(&format!("golden-pack-neg-{tag}"));
        let packs_dir = dir.path().join("objects/packs");
        fs::create_dir_all(&packs_dir).unwrap();
        fs::write(packs_dir.join("pack-neg.pack"), pack).unwrap();
        fs::write(packs_dir.join("pack-neg.idx"), idx).unwrap();
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        assert!(
            store.get(id).is_err(),
            "kernel unexpectedly accepted malformed case `{tag}`"
        );
    };

    // 1. Bad .idx magic
    let mut bad_idx_magic = valid_idx.to_vec();
    bad_idx_magic[0] = b'X';
    assert_eq!(
        ref_pack::parse_idx(&bad_idx_magic),
        Err(PackDecodeError::BadMagic)
    );
    assert_kernel_rejects("bad-idx-magic", valid_pack, &bad_idx_magic, &first_id);

    // 2. Bad .idx CRC32C
    let mut bad_idx_crc = valid_idx.to_vec();
    let last = bad_idx_crc.len() - 1;
    bad_idx_crc[last] ^= 0x01;
    assert_eq!(
        ref_pack::parse_idx(&bad_idx_crc),
        Err(PackDecodeError::CrcMismatch)
    );
    assert_kernel_rejects("bad-idx-crc", valid_pack, &bad_idx_crc, &first_id);

    // 3. Bad .idx length (trailing byte)
    let mut bad_idx_len = valid_idx.to_vec();
    bad_idx_len.push(0x00);
    assert_eq!(
        ref_pack::parse_idx(&bad_idx_len),
        Err(PackDecodeError::LengthMismatch)
    );
    assert_kernel_rejects("bad-idx-len", valid_pack, &bad_idx_len, &first_id);

    // 4. Bad .pack magic
    let bad_pack_magic = rewrite_pack_version(valid_pack, 0x09);
    assert_eq!(
        ref_pack::parse_pack(&bad_pack_magic),
        Err(PackDecodeError::BadMagic)
    );
    assert_kernel_rejects("bad-pack-magic", &bad_pack_magic, valid_idx, &first_id);

    // 5. Delta entries (modes 2 and 3) inside a v1 (ORDPACK\x01) packfile must be rejected
    let delta_raw_in_v1 = rewrite_pack_version(valid_pack, 0x01);
    let r_idx = ref_pack::parse_idx(valid_idx).unwrap();
    let r_pack = ref_pack::parse_pack(&delta_raw_in_v1).unwrap();
    let delta_digest = base_case.all("obj_digest")[1];
    let delta_rec = r_idx.lookup(delta_digest).unwrap();
    assert_eq!(
        r_pack.read_object(r_idx.alg, delta_rec),
        Err(PackDecodeError::DeltaInV1Pack)
    );
    let delta_id = ObjectId::from_digest(HashAlgorithm::Sha384, delta_digest).unwrap();
    assert_kernel_rejects("delta-raw-in-v1", &delta_raw_in_v1, valid_idx, &delta_id);

    let lz4_delta_case = cases
        .iter()
        .find(|c| c.id == "v2-sha384-delta-lz4")
        .expect("v2-sha384-delta-lz4 case");
    let delta_lz4_in_v1 = rewrite_pack_version(lz4_delta_case.one("pack"), 0x01);
    let lz4_idx = ref_pack::parse_idx(lz4_delta_case.one("idx")).unwrap();
    let lz4_pack_v1 = ref_pack::parse_pack(&delta_lz4_in_v1).unwrap();
    let lz4_delta_digest = lz4_delta_case.all("obj_digest")[1];
    assert_eq!(
        lz4_pack_v1.read_object(lz4_idx.alg, lz4_idx.lookup(lz4_delta_digest).unwrap()),
        Err(PackDecodeError::DeltaInV1Pack)
    );
    let lz4_delta_id = ObjectId::from_digest(HashAlgorithm::Sha384, lz4_delta_digest).unwrap();
    assert_kernel_rejects(
        "delta-lz4-in-v1",
        &delta_lz4_in_v1,
        lz4_delta_case.one("idx"),
        &lz4_delta_id,
    );

    // 6. Zstd entries (modes 4 and 5) inside v1 or v2 packs must be rejected
    let v3_cases = parse(PACK_V3);
    let zstd_case = v3_cases
        .iter()
        .find(|c| c.id == "v3-sha384-raw-and-zstd")
        .expect("v3-sha384-raw-and-zstd case");
    let zstd_idx = ref_pack::parse_idx(zstd_case.one("idx")).unwrap();
    let zstd_headers = ref_pack::parse_pack(zstd_case.one("pack"))
        .unwrap()
        .scan_entry_headers()
        .unwrap();
    let zstd_offset = zstd_headers
        .iter()
        .find(|&&(_, comp, _, _)| comp == COMP_ZSTD)
        .expect("COMP_ZSTD entry")
        .0;
    let zstd_rec = zstd_idx
        .records
        .iter()
        .find(|r| r.offset == zstd_offset)
        .expect("COMP_ZSTD idx record");
    let zstd_id = ObjectId::from_digest(HashAlgorithm::Sha384, &zstd_rec.digest).unwrap();

    for (ver, label) in [(0x01, "zstd-in-v1"), (0x02, "zstd-in-v2")] {
        let downgraded = rewrite_pack_version(zstd_case.one("pack"), ver);
        let rp = ref_pack::parse_pack(&downgraded).unwrap();
        assert_eq!(
            rp.read_object(zstd_idx.alg, zstd_rec),
            Err(PackDecodeError::ZstdInNonV3Pack),
            "reference must reject COMP_ZSTD in v{ver}"
        );
        assert_kernel_rejects(label, &downgraded, zstd_case.one("idx"), &zstd_id);
    }

    let delta_zstd_case = v3_cases
        .iter()
        .find(|c| c.id == "v3-sha384-delta-zstd")
        .expect("v3-sha384-delta-zstd case");
    let dz_idx = ref_pack::parse_idx(delta_zstd_case.one("idx")).unwrap();
    let dz_digest = delta_zstd_case.all("obj_digest")[1];
    let dz_rec = dz_idx.lookup(dz_digest).unwrap();
    let dz_id = ObjectId::from_digest(HashAlgorithm::Sha384, dz_digest).unwrap();

    for (ver, label) in [(0x01, "delta-zstd-in-v1"), (0x02, "delta-zstd-in-v2")] {
        let downgraded = rewrite_pack_version(delta_zstd_case.one("pack"), ver);
        let rp = ref_pack::parse_pack(&downgraded).unwrap();
        assert_eq!(
            rp.read_object(dz_idx.alg, dz_rec),
            Err(PackDecodeError::ZstdInNonV3Pack),
            "reference must reject COMP_OFS_DELTA_ZSTD in v{ver}"
        );
        assert_kernel_rejects(label, &downgraded, delta_zstd_case.one("idx"), &dz_id);
    }

    // 7. Legacy modes 0..=3 remain valid inside a v3 (ORDPACK\x03) packfile
    for (case, label) in [
        (base_case, "legacy-raw-and-delta-raw-in-v3"),
        (lz4_delta_case, "legacy-lz4-and-delta-lz4-in-v3"),
    ] {
        let upgraded = rewrite_pack_version(case.one("pack"), 0x03);
        let idx = ref_pack::parse_idx(case.one("idx")).unwrap();
        let rp = ref_pack::parse_pack(&upgraded).unwrap();
        assert_eq!(rp.version, 3);

        let dir = TestDir::new(&format!("golden-pack-v3-compat-{label}"));
        let packs_dir = dir.path().join("objects/packs");
        fs::create_dir_all(&packs_dir).unwrap();
        fs::write(packs_dir.join("pack-compat.pack"), &upgraded).unwrap();
        fs::write(packs_dir.join("pack-compat.idx"), case.one("idx")).unwrap();
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

        for (digest, expected) in case.all("obj_digest").iter().zip(case.all("obj_bytes")) {
            let got_ref = rp
                .read_object(idx.alg, idx.lookup(digest).unwrap())
                .unwrap();
            assert_eq!(got_ref.as_slice(), expected, "{label}: reference bytes");
            let id = ObjectId::from_digest(HashAlgorithm::Sha384, digest).unwrap();
            assert_eq!(
                store.get(&id).unwrap().as_slice(),
                expected,
                "{label}: kernel bytes"
            );
        }
    }

    // 8. Delta chain deeper than MAX_DELTA_CHAIN_DEPTH (33 hops) must be rejected
    let base_obj = Blob {
        content: vec![b'B'; 32],
    }
    .encode()
    .unwrap();
    let base_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &base_obj);
    let len_u8 = u8::try_from(base_obj.len()).unwrap();
    let id_delta = [len_u8, len_u8, 0x80 | 0x10, len_u8];

    let mut deep_pack = Vec::new();
    let mut hdr = [0u8; HEADER_LEN];
    hdr[..8].copy_from_slice(ref_pack::PACK_MAGIC_V2);
    hdr[8] = 1;
    hdr[12..16].copy_from_slice(
        &u32::try_from(MAX_DELTA_CHAIN_DEPTH + 2)
            .unwrap()
            .to_be_bytes(),
    );
    deep_pack.extend_from_slice(&hdr);

    let mut prev_off = deep_pack.len() as u64;
    let mut eh0 = [0u8; ENTRY_HEADER_LEN];
    eh0[0] = COMP_RAW;
    eh0[1..5].copy_from_slice(&u32::try_from(base_obj.len()).unwrap().to_be_bytes());
    eh0[5..9].copy_from_slice(&u32::try_from(base_obj.len()).unwrap().to_be_bytes());
    let mut ec0 = crc32c::crc32c(&eh0);
    ec0 = crc32c::crc32c_append(ec0, &base_obj);
    deep_pack.extend_from_slice(&eh0);
    deep_pack.extend_from_slice(&base_obj);
    deep_pack.extend_from_slice(&ec0.to_be_bytes());

    let mut last_off = prev_off;
    let mut last_stored = 0u32;
    for _ in 0..=MAX_DELTA_CHAIN_DEPTH {
        let cur_off = deep_pack.len() as u64;
        let rel = cur_off - prev_off;
        let mut payload = Vec::with_capacity(8 + id_delta.len());
        payload.extend_from_slice(&rel.to_be_bytes());
        payload.extend_from_slice(&id_delta);
        let stored = u32::try_from(payload.len()).unwrap();
        let mut eh = [0u8; ENTRY_HEADER_LEN];
        eh[0] = COMP_OFS_DELTA_RAW;
        eh[1..5].copy_from_slice(&u32::try_from(base_obj.len()).unwrap().to_be_bytes());
        eh[5..9].copy_from_slice(&stored.to_be_bytes());
        let mut ec = crc32c::crc32c(&eh);
        ec = crc32c::crc32c_append(ec, &payload);
        deep_pack.extend_from_slice(&eh);
        deep_pack.extend_from_slice(&payload);
        deep_pack.extend_from_slice(&ec.to_be_bytes());
        prev_off = cur_off;
        last_off = cur_off;
        last_stored = stored;
    }
    let deep_crc = crc32c::crc32c(&deep_pack);
    deep_pack.extend_from_slice(&deep_crc.to_be_bytes());

    let mut deep_idx = Vec::new();
    let mut ih = [0u8; HEADER_LEN];
    ih[..8].copy_from_slice(ref_pack::IDX_MAGIC);
    ih[8] = 1;
    ih[9] = 48;
    ih[12..16].copy_from_slice(&1u32.to_be_bytes());
    deep_idx.extend_from_slice(&ih);
    deep_idx.extend_from_slice(base_id.digest());
    deep_idx.extend_from_slice(&last_off.to_be_bytes());
    deep_idx.extend_from_slice(&last_stored.to_be_bytes());
    deep_idx.extend_from_slice(&u32::try_from(base_obj.len()).unwrap().to_be_bytes());
    let ic = crc32c::crc32c(&deep_idx);
    deep_idx.extend_from_slice(&ic.to_be_bytes());

    let r_deep_idx = ref_pack::parse_idx(&deep_idx).unwrap();
    let r_deep_pack = ref_pack::parse_pack(&deep_pack).unwrap();
    assert_eq!(
        r_deep_pack.read_object(r_deep_idx.alg, &r_deep_idx.records[0]),
        Err(PackDecodeError::DeltaChainTooDeep)
    );
    assert_kernel_rejects("chain-depth-33", &deep_pack, &deep_idx, &base_id);

    // 9. Per-entry CRC mismatch
    let mut bad_entry_crc = valid_pack.to_vec();
    let first_stored = u32::from_be_bytes(
        bad_entry_crc[HEADER_LEN + 5..HEADER_LEN + 9]
            .try_into()
            .unwrap(),
    ) as usize;
    let entry_crc_pos = HEADER_LEN + ENTRY_HEADER_LEN + first_stored + ENTRY_CRC_LEN - 1;
    bad_entry_crc[entry_crc_pos] ^= 0xFF;
    let body_end = bad_entry_crc.len() - TRAILER_LEN;
    let new_file_crc = crc32c::crc32c(&bad_entry_crc[..body_end]);
    bad_entry_crc[body_end..].copy_from_slice(&new_file_crc.to_be_bytes());
    let r_bad_pack = ref_pack::parse_pack(&bad_entry_crc).unwrap();
    assert_eq!(
        r_bad_pack.read_object(r_idx.alg, r_idx.lookup(first_digest).unwrap()),
        Err(PackDecodeError::CrcMismatch)
    );
    assert_kernel_rejects("bad-entry-crc", &bad_entry_crc, valid_idx, &first_id);
}

/// CI drift guard: ensures the production default `write_pack_stream` output is
/// decoded end-to-end by the independent reference decoder and that its emitted
/// packfile magic and `comp` modes are documented in `docs/m2/format.md` Section 10.
#[test]
fn default_pack_writer_conforms_to_reference_decoder() {
    let small = Blob {
        content: b"hi".to_vec(),
    }
    .encode()
    .unwrap();
    let compressible = Blob {
        content: vec![b'A'; 64],
    }
    .encode()
    .unwrap();
    let base_prefix = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!@#$%^&*()-_=+[]{}|;:',.<>?/`~0123456789abcdefghijkl";
    let mut delta_base_c = base_prefix.to_vec();
    delta_base_c.extend_from_slice(b"|default-guard|");
    let mut delta_targ_c = delta_base_c.clone();
    delta_targ_c.extend_from_slice(&[b'Z'; 64]);
    let delta_base = Blob {
        content: delta_base_c,
    }
    .encode()
    .unwrap();
    let delta_targ = Blob {
        content: delta_targ_c,
    }
    .encode()
    .unwrap();

    let objects = vec![small, compressible, delta_base, delta_targ];
    let mut ids = Vec::with_capacity(objects.len());
    let mut map = HashMap::with_capacity(objects.len());
    for bytes in objects {
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
        ids.push(id.clone());
        map.insert(id, bytes);
    }

    let dir = TestDir::new("default-pack-writer-conformance");
    let packs_dir = dir.path().join("packs");
    let summary = write_pack_stream(&packs_dir, HashAlgorithm::Sha384, ids.clone(), |id| {
        Ok(map.get(id).unwrap().clone())
    })
    .unwrap();

    let pack_bytes = fs::read(&summary.pack_path).unwrap();
    let idx_bytes = fs::read(&summary.idx_path).unwrap();

    let r_pack = ref_pack::parse_pack(&pack_bytes).unwrap_or_else(|e| {
        panic!("reference decoder rejected default write_pack_stream output: {e:?}");
    });
    let r_idx = ref_pack::parse_idx(&idx_bytes).unwrap_or_else(|e| {
        panic!("reference decoder rejected default write_pack_stream index: {e:?}");
    });
    assert_eq!(
        r_pack.pack_stem(),
        summary.pack_path.file_stem().unwrap().to_str().unwrap()
    );

    let headers = r_pack.scan_entry_headers().unwrap();
    assert_eq!(headers.len(), ids.len());

    for id in &ids {
        let rec = r_idx
            .lookup(id.digest())
            .expect("default pack index must contain every written object");
        let decoded = r_pack
            .read_object(r_idx.alg, rec)
            .expect("reference decoder must reconstruct every default-written object");
        assert_eq!(decoded, *map.get(id).unwrap());
    }

    // Verify docs/m2/format.md Section 10 documents the emitted magic and every comp mode.
    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/m2/format.md");
    let doc = fs::read_to_string(&doc_path).unwrap();
    let sec10_start = doc.find("## 10. ").expect("Section 10 in format.md");
    let sec10_end = doc[sec10_start..]
        .find("## 11. ")
        .expect("Section 11 in format.md");
    let sec10 = &doc[sec10_start..sec10_start + sec10_end];

    let magic_hex = hex::encode(&pack_bytes[..8]);
    assert!(
        sec10.contains(&magic_hex),
        "docs/m2/format.md Section 10 does not document default packfile magic `{magic_hex}`"
    );
    for (_, comp, _, _) in headers {
        let mode_marker = format!("| `{comp}` |");
        assert!(
            sec10.contains(&mode_marker),
            "docs/m2/format.md Section 10 does not document default packfile comp mode `{comp}`"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
#[ignore = "regenerates crates/pqvcs-kernel/vectors/pack/*.txt"]
fn generate_pack_vectors() {
    generate::run();
}
