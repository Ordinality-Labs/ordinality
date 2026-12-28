//! Golden vectors for draft v1/v2 packfiles (`.pack`), sorted indexes (`.idx`),
//! and custom LEB128 byte-delta streams (`vectors/pack/`).
//!
//! Every vector is verified against BOTH:
//! - the independent reference decoder in `tests/integration/reference/pack.rs`
//!   (written directly from `docs/m2/format.md` Section 10 without calling
//!   `pqvcs_kernel`), and
//! - the production `pqvcs_kernel` store (`FsStore` + `write_pack_stream` /
//!   `write_v1_pack`).

use std::collections::HashMap;
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::pack::write_pack_stream;
#[cfg(debug_assertions)]
use pqvcs_kernel_store::pack::{write_v1_pack, write_v2_pack_stream};
use pqvcs_kernel_store::FsStore;

use crate::reference::hash::digest_by_name;
use crate::reference::pack::{
    self as ref_pack, DeltaDecodeError, PackAlg, PackDecodeError, COMP_LZ4, COMP_OFS_DELTA_LZ4,
    COMP_OFS_DELTA_RAW, COMP_RAW, ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN,
    MAX_DELTA_CHAIN_DEPTH, MAX_OBJECT_LEN, TRAILER_LEN,
};
use crate::test_dir::TestDir;
use crate::vector_file::{be_u64, parse, Case};

const PACK_V1: &str = include_str!("../../../pqvcs-kernel/vectors/pack/pack-v1.txt");
const PACK_V2: &str = include_str!("../../../pqvcs-kernel/vectors/pack/pack-v2.txt");
const DELTA: &str = include_str!("../../../pqvcs-kernel/vectors/pack/delta.txt");

fn parse_alg(bytes: &[u8]) -> (HashAlgorithm, PackAlg) {
    match bytes {
        b"sha384" => (HashAlgorithm::Sha384, PackAlg::Sha384),
        b"sha512" => (HashAlgorithm::Sha512, PackAlg::Sha512),
        other => panic!("unexpected algorithm: {:?}", std::str::from_utf8(other)),
    }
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

    // 3. Kernel writer determinism check
    let write_dir = TestDir::new(&format!("golden-pack-write-{}", case.id));
    let write_packs = write_dir.path().join("packs");
    let mut ids = Vec::with_capacity(digests.len());
    let mut map = HashMap::with_capacity(digests.len());
    for (digest, obj) in digests.iter().zip(&objs) {
        let id = ObjectId::from_digest(k_alg, digest).unwrap();
        ids.push(id.clone());
        map.insert(id, obj.to_vec());
    }

    if expected_version == 2 {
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
    } else {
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
    let mut bad_pack_magic = valid_pack.to_vec();
    bad_pack_magic[7] = 0x09;
    let body_end = bad_pack_magic.len() - TRAILER_LEN;
    let crc = crc32c::crc32c(&bad_pack_magic[..body_end]);
    bad_pack_magic[body_end..].copy_from_slice(&crc.to_be_bytes());
    assert_eq!(
        ref_pack::parse_pack(&bad_pack_magic),
        Err(PackDecodeError::BadMagic)
    );
    assert_kernel_rejects("bad-pack-magic", &bad_pack_magic, valid_idx, &first_id);

    // 5. Delta entry inside a v1 (ORDPACK\x01) packfile must be rejected
    let mut delta_in_v1 = valid_pack.to_vec();
    delta_in_v1[7] = 0x01;
    let body_end = delta_in_v1.len() - TRAILER_LEN;
    let crc = crc32c::crc32c(&delta_in_v1[..body_end]);
    delta_in_v1[body_end..].copy_from_slice(&crc.to_be_bytes());
    let r_idx = ref_pack::parse_idx(valid_idx).unwrap();
    let r_pack = ref_pack::parse_pack(&delta_in_v1).unwrap();
    let delta_digest = base_case.all("obj_digest")[1];
    let delta_rec = r_idx.lookup(delta_digest).unwrap();
    assert_eq!(
        r_pack.read_object(r_idx.alg, delta_rec),
        Err(PackDecodeError::DeltaInV1Pack)
    );
    let delta_id = ObjectId::from_digest(HashAlgorithm::Sha384, delta_digest).unwrap();
    assert_kernel_rejects("delta-in-v1", &delta_in_v1, valid_idx, &delta_id);

    // 6. Delta chain deeper than MAX_DELTA_CHAIN_DEPTH (33 hops) must be rejected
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

    // 7. Per-entry CRC mismatch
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

// =========================================================================
// Vector generator (run with `-- --ignored` when intentionally updating)
// =========================================================================

#[cfg(debug_assertions)]
#[test]
#[ignore = "regenerates crates/pqvcs-kernel/vectors/pack/*.txt"]
fn generate_pack_vectors() {
    use crate::golden::Out;

    // --- 1. pack-v1.txt ---
    {
        let mut out = Out::new(
            "Golden vectors for draft v1 packfiles (ORDPACK\\x01) and sorted indexes (ORDPIDX\\x01).\n\
             Format: `key = lowercasehex`; each case starts with tcId. Text fields (`alg`, `pack_name`)\n\
             are ASCII bytes. Repeated `obj_digest` and `obj_bytes` keys list the packed objects in\n\
             sorted digest order. `pack` is the complete `.pack` file and `idx` is the complete `.idx` file.",
        );

        // Case 1: SHA-384 with one COMP_RAW blob and one COMP_LZ4 blob
        let b_raw = Blob {
            content: b"hi".to_vec(),
        }
        .encode()
        .unwrap();
        let b_lz4 = Blob {
            content: vec![b'A'; 48],
        }
        .encode()
        .unwrap();
        let mut objs = vec![
            (ObjectId::of_encoded(HashAlgorithm::Sha384, &b_raw), b_raw),
            (ObjectId::of_encoded(HashAlgorithm::Sha384, &b_lz4), b_lz4),
        ];
        objs.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
        let dir = TestDir::new("gen-v1-sha384");
        let summary = write_v1_pack(dir.path(), HashAlgorithm::Sha384, objs.clone()).unwrap();
        let pack_bytes = fs::read(&summary.pack_path).unwrap();
        let idx_bytes = fs::read(&summary.idx_path).unwrap();
        let pack_name = summary.pack_path.file_stem().unwrap().to_str().unwrap();

        out.case(
            "v1-sha384-raw-and-lz4",
            "SHA-384 v1 pack with one COMP_RAW (0) blob and one COMP_LZ4 (1) blob.",
        );
        out.kv("alg", b"sha384");
        out.kv("pack_name", pack_name.as_bytes());
        for (id, bytes) in &objs {
            out.kv("obj_digest", id.digest());
            out.kv("obj_bytes", bytes);
        }
        out.kv("pack", &pack_bytes);
        out.kv("idx", &idx_bytes);

        // Case 2: SHA-512 with one COMP_RAW blob
        let b_512 = Blob {
            content: b"hi".to_vec(),
        }
        .encode()
        .unwrap();
        let id_512 = ObjectId::of_encoded(HashAlgorithm::Sha512, &b_512);
        let dir512 = TestDir::new("gen-v1-sha512");
        let sum512 = write_v1_pack(
            dir512.path(),
            HashAlgorithm::Sha512,
            vec![(id_512.clone(), b_512.clone())],
        )
        .unwrap();
        let pack512 = fs::read(&sum512.pack_path).unwrap();
        let idx512 = fs::read(&sum512.idx_path).unwrap();
        let name512 = sum512.pack_path.file_stem().unwrap().to_str().unwrap();

        out.case(
            "v1-sha512-raw",
            "SHA-512 v1 pack (alg=2, 64-byte digests, 80-byte index records) with one COMP_RAW blob.",
        );
        out.kv("alg", b"sha512");
        out.kv("pack_name", name512.as_bytes());
        out.kv("obj_digest", id_512.digest());
        out.kv("obj_bytes", &b_512);
        out.kv("pack", &pack512);
        out.kv("idx", &idx512);

        out.write("../pqvcs-kernel/vectors/pack", "pack-v1.txt");
    }

    // --- 2. pack-v2.txt ---
    {
        let mut out = Out::new(
            "Golden vectors for draft v2 offset-delta packfiles (ORDPACK\\x02) and sorted indexes (ORDPIDX\\x01).\n\
             Covers COMP_OFS_DELTA_RAW (2), COMP_OFS_DELTA_LZ4 (3), and multi-hop chained deltas.\n\
             Format: `key = lowercasehex`; each case starts with tcId.",
        );

        let shared_prefix =
            b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!@#$%^&*()-_=+[]{}";

        // Case 1: COMP_OFS_DELTA_RAW (2)
        let mut c1 = shared_prefix.to_vec();
        c1.extend_from_slice(b":rev-a");
        let mut c2 = shared_prefix.to_vec();
        c2.extend_from_slice(b":rev-b");
        let b1 = Blob { content: c1 }.encode().unwrap();
        let b2 = Blob { content: c2 }.encode().unwrap();
        let mut objs_raw = vec![
            (ObjectId::of_encoded(HashAlgorithm::Sha384, &b1), b1),
            (ObjectId::of_encoded(HashAlgorithm::Sha384, &b2), b2),
        ];
        objs_raw.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
        let dir = TestDir::new("gen-v2-delta-raw");
        let map: HashMap<_, _> = objs_raw.iter().cloned().collect();
        let ids: Vec<_> = objs_raw.iter().map(|(id, _)| id.clone()).collect();
        let sum = write_pack_stream(dir.path(), HashAlgorithm::Sha384, ids, |id| {
            Ok(map.get(id).unwrap().clone())
        })
        .unwrap();
        let pack_bytes = fs::read(&sum.pack_path).unwrap();
        let idx_bytes = fs::read(&sum.idx_path).unwrap();
        let name = sum.pack_path.file_stem().unwrap().to_str().unwrap();

        let rp = ref_pack::parse_pack(&pack_bytes).unwrap();
        let hdrs = rp.scan_entry_headers().unwrap();
        assert_eq!(hdrs[1].1, COMP_OFS_DELTA_RAW, "expected COMP_OFS_DELTA_RAW");

        out.case(
            "v2-sha384-delta-raw",
            "SHA-384 v2 pack with a COMP_RAW base entry and a COMP_OFS_DELTA_RAW (2) entry.",
        );
        out.kv("alg", b"sha384");
        out.kv("pack_name", name.as_bytes());
        for (id, bytes) in &objs_raw {
            out.kv("obj_digest", id.digest());
            out.kv("obj_bytes", bytes);
        }
        out.kv("pack", &pack_bytes);
        out.kv("idx", &idx_bytes);

        // Case 2: COMP_OFS_DELTA_LZ4 (3)
        // Base (136 bytes) and target (200 bytes) share size_bucket 8 (128..=255),
        // with digest(base) < digest(target). Target appends 64 repeated 'Z' bytes
        // so the delta has a repetitive literal insert that LZ4 compresses smaller
        // than a raw delta (COMP_OFS_DELTA_LZ4 = 3).
        let long_prefix = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!@#$%^&*()-_=+[]{}|;:',.<>?/`~0123456789abcdefghijkl";
        let mut chosen_lz4 = None;
        for nonce in 0u32..100 {
            let mut base_c = long_prefix.to_vec();
            base_c.extend_from_slice(format!("|n{nonce:02}|").as_bytes());
            let mut targ_c = base_c.clone();
            targ_c.extend_from_slice(&[b'Z'; 64]);
            let b_base = Blob { content: base_c }.encode().unwrap();
            let b_targ = Blob { content: targ_c }.encode().unwrap();
            let id_base = ObjectId::of_encoded(HashAlgorithm::Sha384, &b_base);
            let id_targ = ObjectId::of_encoded(HashAlgorithm::Sha384, &b_targ);
            if id_base.digest() < id_targ.digest() {
                chosen_lz4 = Some(vec![(id_base, b_base), (id_targ, b_targ)]);
                break;
            }
        }
        let objs_lz4 = chosen_lz4.expect("found deterministic delta-lz4 seed");
        let dir2 = TestDir::new("gen-v2-delta-lz4");
        let map2: HashMap<_, _> = objs_lz4.iter().cloned().collect();
        let ids2: Vec<_> = objs_lz4.iter().map(|(id, _)| id.clone()).collect();
        let sum2 = write_pack_stream(dir2.path(), HashAlgorithm::Sha384, ids2, |id| {
            Ok(map2.get(id).unwrap().clone())
        })
        .unwrap();
        let pack2 = fs::read(&sum2.pack_path).unwrap();
        let idx2 = fs::read(&sum2.idx_path).unwrap();
        let name2 = sum2.pack_path.file_stem().unwrap().to_str().unwrap();

        let rp2 = ref_pack::parse_pack(&pack2).unwrap();
        let hdrs2 = rp2.scan_entry_headers().unwrap();
        assert_eq!(
            hdrs2[1].1, COMP_OFS_DELTA_LZ4,
            "expected COMP_OFS_DELTA_LZ4, got {:?}",
            hdrs2
        );

        out.case(
            "v2-sha384-delta-lz4",
            "SHA-384 v2 pack with a full base entry and a COMP_OFS_DELTA_LZ4 (3) entry.",
        );
        out.kv("alg", b"sha384");
        out.kv("pack_name", name2.as_bytes());
        for (id, bytes) in &objs_lz4 {
            out.kv("obj_digest", id.digest());
            out.kv("obj_bytes", bytes);
        }
        out.kv("pack", &pack2);
        out.kv("idx", &idx2);

        // Case 3: Chained delta (depth 2: entry 0 -> entry 1 -> entry 2)
        // Find a deterministic seed where digest(v0) < digest(v1) < digest(v2) and
        // v1 adds a 24-byte unique suffix to v0, and v2 adds a 1-byte edit to v1
        // so entry 2 chooses entry 1 as its delta base (strictly smaller delta than against entry 0).
        let mut chosen = None;
        for nonce in 0u32..500 {
            let mut v0 = long_prefix.to_vec();
            v0.extend_from_slice(format!("|seed-{nonce:03}|").as_bytes());
            let mut v1 = v0.clone();
            v1.extend_from_slice(b"mid-layer-0123456789abcd");
            let mut v2 = v1.clone();
            v2.extend_from_slice(b"!");

            let e0 = Blob { content: v0 }.encode().unwrap();
            let e1 = Blob { content: v1 }.encode().unwrap();
            let e2 = Blob { content: v2 }.encode().unwrap();
            let i0 = ObjectId::of_encoded(HashAlgorithm::Sha384, &e0);
            let i1 = ObjectId::of_encoded(HashAlgorithm::Sha384, &e1);
            let i2 = ObjectId::of_encoded(HashAlgorithm::Sha384, &e2);
            if i0.digest() < i1.digest() && i1.digest() < i2.digest() {
                chosen = Some(vec![(i0, e0), (i1, e1), (i2, e2)]);
                break;
            }
        }
        let objs_chain = chosen.expect("found deterministic sorted chain seed");
        let dir3 = TestDir::new("gen-v2-chain");
        let map3: HashMap<_, _> = objs_chain.iter().cloned().collect();
        let ids3: Vec<_> = objs_chain.iter().map(|(id, _)| id.clone()).collect();
        let sum3 = write_pack_stream(dir3.path(), HashAlgorithm::Sha384, ids3, |id| {
            Ok(map3.get(id).unwrap().clone())
        })
        .unwrap();
        let pack3 = fs::read(&sum3.pack_path).unwrap();
        let idx3 = fs::read(&sum3.idx_path).unwrap();
        let name3 = sum3.pack_path.file_stem().unwrap().to_str().unwrap();

        let rp3 = ref_pack::parse_pack(&pack3).unwrap();
        let hdrs3 = rp3.scan_entry_headers().unwrap();
        assert_eq!(hdrs3.len(), 3);
        assert_eq!(hdrs3[1].1, COMP_OFS_DELTA_RAW);
        assert_eq!(hdrs3[2].1, COMP_OFS_DELTA_RAW);
        let off1 = hdrs3[1].0;
        let off2 = hdrs3[2].0;
        let rel2 = u64::from_be_bytes(
            pack3[off2 as usize + ENTRY_HEADER_LEN..off2 as usize + ENTRY_HEADER_LEN + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            off2 - rel2,
            off1,
            "entry 2 must chain onto entry 1 (depth 2)"
        );

        out.case(
            "v2-sha384-chained-delta",
            "SHA-384 v2 pack with a 3-entry chain: full base -> depth-1 delta -> depth-2 delta.",
        );
        out.kv("alg", b"sha384");
        out.kv("pack_name", name3.as_bytes());
        for (id, bytes) in &objs_chain {
            out.kv("obj_digest", id.digest());
            out.kv("obj_bytes", bytes);
        }
        out.kv("pack", &pack3);
        out.kv("idx", &idx3);

        out.write("../pqvcs-kernel/vectors/pack", "pack-v2.txt");
    }

    // --- 3. delta.txt ---
    {
        let mut out = Out::new(
            "Golden vectors for the custom LEB128 copy-and-insert byte-delta wire format.\n\
             Valid cases carry `base`, `target`, and `delta` (or `base_len` + `fill_byte` for the 64 KiB\n\
             zero-length COPY case). Negative cases carry `base`, `delta`, and `error` (ASCII error name).",
        );

        // Valid 1: copy-and-insert
        let base = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let target = b"0123456789abcdefXYZmno";
        let delta: &[u8] = &[
            0x24, // base_len = 36
            0x16, // target_len = 22
            0x90, 0x10, // COPY offset=0, len=16 ("0123456789abcdef")
            0x03, b'X', b'Y', b'Z', // INSERT 3 bytes ("XYZ")
            0x91, 0x16, 0x03, // COPY offset=22, len=3 ("mno")
        ];
        assert_eq!(
            ref_pack::apply_delta(base, delta, MAX_OBJECT_LEN).unwrap(),
            target
        );
        out.case(
            "copy-and-insert",
            "Copies a 16-byte prefix at offset 0, inserts 3 literal bytes, then copies 3 bytes at offset 22.",
        );
        out.kv("base", base);
        out.kv("target", target);
        out.kv("delta", delta);

        // Valid 2: insert-only
        let base2 = b"old";
        let target2 = b"new!";
        let delta2: &[u8] = &[0x03, 0x04, 0x04, b'n', b'e', b'w', b'!'];
        assert_eq!(
            ref_pack::apply_delta(base2, delta2, MAX_OBJECT_LEN).unwrap(),
            target2
        );
        out.case(
            "insert-only",
            "Replaces a 3-byte base with 4 literal bytes via a single INSERT (0x04).",
        );
        out.kv("base", base2);
        out.kv("target", target2);
        out.kv("delta", delta2);

        // Valid 3: copy_len == 0 encodes 0x10000 (65,536 bytes)
        let delta_64k: &[u8] = &[
            0x80, 0x80, 0x04, // base_len = 65536 (0x10000)
            0x80, 0x80, 0x04, // target_len = 65536 (0x10000)
            0x80, // COPY offset=0, len=0 -> 0x10000 bytes
        ];
        assert_eq!(
            ref_pack::apply_delta(&vec![0x41; 0x10000], delta_64k, MAX_OBJECT_LEN)
                .unwrap()
                .len(),
            0x10000
        );
        out.case(
            "copy-zero-len-64k",
            "COPY opcode 0x80 (offset=0, copy_len=0) copies 0x10000 (65,536) bytes from base.",
        );
        out.kv("base_len", &65_536u64.to_be_bytes());
        out.kv("fill_byte", &[0x41]);
        out.kv("delta", delta_64k);

        // Negative cases
        type NegDeltaCase<'a> = (&'a str, &'a str, &'a [u8], &'a [u8], DeltaDecodeError);
        let neg_cases: &[NegDeltaCase<'_>] = &[
            (
                "invalid-opcode-zero",
                "Reserved opcode 0x00 must be rejected as invalid-opcode.",
                b"abcd",
                &[0x04, 0x04, 0x00],
                DeltaDecodeError::InvalidOpcode,
            ),
            (
                "base-len-mismatch",
                "Declared base_len (5) differs from actual base length (4).",
                b"abcd",
                &[0x05, 0x04, 0x04, b'a', b'b', b'c', b'd'],
                DeltaDecodeError::BaseLengthMismatch,
            ),
            (
                "copy-out-of-bounds",
                "COPY requests 5 bytes from a 4-byte base.",
                b"abcd",
                &[0x04, 0x05, 0x90, 0x05],
                DeltaDecodeError::CopyOutOfBounds,
            ),
            (
                "truncated-copy",
                "COPY command sets length-byte bit 0x10 but omits the length byte.",
                b"abcd",
                &[0x04, 0x04, 0x90],
                DeltaDecodeError::Truncated,
            ),
            (
                "truncated-insert",
                "INSERT command declares 4 literal bytes but only 2 remain.",
                b"abcd",
                &[0x04, 0x04, 0x04, b'a', b'b'],
                DeltaDecodeError::Truncated,
            ),
            (
                "output-len-mismatch",
                "Stream ends after emitting 2 bytes when target_len is 4.",
                b"abcd",
                &[0x04, 0x04, 0x02, b'a', b'b'],
                DeltaDecodeError::OutputLengthMismatch,
            ),
            (
                "varint-overflow",
                "LEB128 varint overflows u64 after 10 continuation bytes.",
                b"abcd",
                &[
                    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x04,
                ],
                DeltaDecodeError::VarintOverflow,
            ),
        ];

        for &(id, comment, b, d, err) in neg_cases {
            assert_eq!(
                ref_pack::apply_delta(b, d, MAX_OBJECT_LEN),
                Err(err),
                "neg case {id}"
            );
            out.case(id, comment);
            out.kv("base", b);
            out.kv("delta", d);
            out.kv("error", err.as_str().as_bytes());
        }

        out.write("../pqvcs-kernel/vectors/pack", "delta.txt");
    }

    // Sanity-check that digest_by_name is exercised.
    assert_eq!(digest_by_name("sha384", b"").len(), 48);
}
