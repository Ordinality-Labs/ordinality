//! Vector generator for `crates/pqvcs-kernel/vectors/pack/*.txt`.
//! Run with:
//! `cargo test -p pqvcs-kernel-store --test integration golden_pack::generate_pack_vectors -- --ignored`

use std::collections::HashMap;
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel_store::pack::{write_pack_stream, write_v1_pack, write_v2_pack_stream};

use crate::golden::Out;
use crate::reference::hash::digest_by_name;
use crate::reference::pack::{
    self as ref_pack, DeltaDecodeError, PackAlg, COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW,
    COMP_OFS_DELTA_ZSTD, COMP_RAW, COMP_ZSTD, ENTRY_HEADER_LEN, MAX_OBJECT_LEN,
};
use crate::test_dir::TestDir;

pub(super) fn run() {
    generate_pack_v1();
    generate_pack_v2();
    generate_pack_v3();
    generate_delta();

    // Sanity-check that digest_by_name is exercised.
    assert_eq!(digest_by_name("sha384", b"").len(), 48);
}

fn generate_pack_v1() {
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

fn generate_pack_v2() {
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
    let sum = write_v2_pack_stream(dir.path(), HashAlgorithm::Sha384, ids, |id| {
        Ok(map.get(id).unwrap().clone())
    })
    .unwrap();
    let pack_bytes = fs::read(&sum.pack_path).unwrap();
    let idx_bytes = fs::read(&sum.idx_path).unwrap();
    let name = sum.pack_path.file_stem().unwrap().to_str().unwrap();

    let rp = ref_pack::parse_pack(&pack_bytes).unwrap();
    assert_eq!(rp.version, 2);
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
    let sum2 = write_v2_pack_stream(dir2.path(), HashAlgorithm::Sha384, ids2, |id| {
        Ok(map2.get(id).unwrap().clone())
    })
    .unwrap();
    let pack2 = fs::read(&sum2.pack_path).unwrap();
    let idx2 = fs::read(&sum2.idx_path).unwrap();
    let name2 = sum2.pack_path.file_stem().unwrap().to_str().unwrap();

    let rp2 = ref_pack::parse_pack(&pack2).unwrap();
    assert_eq!(rp2.version, 2);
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
    let sum3 = write_v2_pack_stream(dir3.path(), HashAlgorithm::Sha384, ids3, |id| {
        Ok(map3.get(id).unwrap().clone())
    })
    .unwrap();
    let pack3 = fs::read(&sum3.pack_path).unwrap();
    let idx3 = fs::read(&sum3.idx_path).unwrap();
    let name3 = sum3.pack_path.file_stem().unwrap().to_str().unwrap();

    let rp3 = ref_pack::parse_pack(&pack3).unwrap();
    assert_eq!(rp3.version, 2);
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

fn generate_pack_v3() {
    let mut out = Out::new(
        "Golden vectors for draft v3 Zstd offset-delta packfiles (ORDPACK\\x03) and sorted indexes (ORDPIDX\\x01).\n\
         Covers COMP_RAW (0), COMP_ZSTD (4), COMP_OFS_DELTA_ZSTD (5), and multi-hop chained deltas.\n\
         Format: `key = lowercasehex`; each case starts with tcId.",
    );

    // Case 1: SHA-384 with one COMP_RAW (0) blob and one COMP_ZSTD (4) blob
    let b_raw = Blob {
        content: b"hi".to_vec(),
    }
    .encode()
    .unwrap();
    let b_zstd = Blob {
        content: vec![b'A'; 48],
    }
    .encode()
    .unwrap();
    let mut objs_base = vec![
        (ObjectId::of_encoded(HashAlgorithm::Sha384, &b_raw), b_raw),
        (ObjectId::of_encoded(HashAlgorithm::Sha384, &b_zstd), b_zstd),
    ];
    objs_base.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
    let dir1 = TestDir::new("gen-v3-raw-zstd");
    let map1: HashMap<_, _> = objs_base.iter().cloned().collect();
    let ids1: Vec<_> = objs_base.iter().map(|(id, _)| id.clone()).collect();
    let sum1 = write_pack_stream(dir1.path(), HashAlgorithm::Sha384, ids1, |id| {
        Ok(map1.get(id).unwrap().clone())
    })
    .unwrap();
    let pack1 = fs::read(&sum1.pack_path).unwrap();
    let idx1 = fs::read(&sum1.idx_path).unwrap();
    let name1 = sum1.pack_path.file_stem().unwrap().to_str().unwrap();

    let rp1 = ref_pack::parse_pack(&pack1).unwrap();
    assert_eq!(rp1.version, 3);
    let hdrs1 = rp1.scan_entry_headers().unwrap();
    assert_eq!(hdrs1.len(), 2);
    assert!(
        hdrs1.iter().any(|h| h.1 == COMP_RAW) && hdrs1.iter().any(|h| h.1 == COMP_ZSTD),
        "expected COMP_RAW and COMP_ZSTD in v3-sha384-raw-and-zstd, got {:?}",
        hdrs1
    );

    out.case(
        "v3-sha384-raw-and-zstd",
        "SHA-384 v3 pack with one COMP_ZSTD (4) blob and one COMP_RAW (0) blob.",
    );
    out.kv("alg", b"sha384");
    out.kv("pack_name", name1.as_bytes());
    for (id, bytes) in &objs_base {
        out.kv("obj_digest", id.digest());
        out.kv("obj_bytes", bytes);
    }
    out.kv("pack", &pack1);
    out.kv("idx", &idx1);

    // Case 2: COMP_OFS_DELTA_ZSTD (5)
    let long_prefix = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!@#$%^&*()-_=+[]{}|;:',.<>?/`~0123456789abcdefghijkl";
    let mut chosen_zstd = None;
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
            chosen_zstd = Some(vec![(id_base, b_base), (id_targ, b_targ)]);
            break;
        }
    }
    let objs_dz = chosen_zstd.expect("found deterministic delta-zstd seed");
    let dir2 = TestDir::new("gen-v3-delta-zstd");
    let map2: HashMap<_, _> = objs_dz.iter().cloned().collect();
    let ids2: Vec<_> = objs_dz.iter().map(|(id, _)| id.clone()).collect();
    let sum2 = write_pack_stream(dir2.path(), HashAlgorithm::Sha384, ids2, |id| {
        Ok(map2.get(id).unwrap().clone())
    })
    .unwrap();
    let pack2 = fs::read(&sum2.pack_path).unwrap();
    let idx2 = fs::read(&sum2.idx_path).unwrap();
    let name2 = sum2.pack_path.file_stem().unwrap().to_str().unwrap();

    let rp2 = ref_pack::parse_pack(&pack2).unwrap();
    assert_eq!(rp2.version, 3);
    let hdrs2 = rp2.scan_entry_headers().unwrap();
    assert_eq!(
        hdrs2[1].1, COMP_OFS_DELTA_ZSTD,
        "expected COMP_OFS_DELTA_ZSTD, got {:?}",
        hdrs2
    );

    out.case(
        "v3-sha384-delta-zstd",
        "SHA-384 v3 pack with a full base entry and a COMP_OFS_DELTA_ZSTD (5) entry.",
    );
    out.kv("alg", b"sha384");
    out.kv("pack_name", name2.as_bytes());
    for (id, bytes) in &objs_dz {
        out.kv("obj_digest", id.digest());
        out.kv("obj_bytes", bytes);
    }
    out.kv("pack", &pack2);
    out.kv("idx", &idx2);

    // Case 3: Chained delta in v3 (depth 2: entry 0 -> entry 1 -> entry 2)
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
    let objs_chain = chosen.expect("found deterministic sorted v3 chain seed");
    let dir3 = TestDir::new("gen-v3-chain");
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
    assert_eq!(rp3.version, 3);
    let hdrs3 = rp3.scan_entry_headers().unwrap();
    assert_eq!(hdrs3.len(), 3);
    assert!(matches!(
        hdrs3[1].1,
        COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_ZSTD
    ));
    assert!(matches!(
        hdrs3[2].1,
        COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_ZSTD
    ));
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
        "v3-sha384-chained-delta",
        "SHA-384 v3 pack with a 3-entry chain: full base -> depth-1 delta -> depth-2 delta.",
    );
    out.kv("alg", b"sha384");
    out.kv("pack_name", name3.as_bytes());
    for (id, bytes) in &objs_chain {
        out.kv("obj_digest", id.digest());
        out.kv("obj_bytes", bytes);
    }
    out.kv("pack", &pack3);
    out.kv("idx", &idx3);

    // Case 4: SHA-512 v3 pack with a COMP_ZSTD (4) blob
    let b_512 = Blob {
        content: vec![b'B'; 64],
    }
    .encode()
    .unwrap();
    let id_512 = ObjectId::of_encoded(HashAlgorithm::Sha512, &b_512);
    let dir4 = TestDir::new("gen-v3-sha512");
    let sum4 = write_pack_stream(
        dir4.path(),
        HashAlgorithm::Sha512,
        vec![id_512.clone()],
        |_| Ok(b_512.clone()),
    )
    .unwrap();
    let pack4 = fs::read(&sum4.pack_path).unwrap();
    let idx4 = fs::read(&sum4.idx_path).unwrap();
    let name4 = sum4.pack_path.file_stem().unwrap().to_str().unwrap();

    let rp4 = ref_pack::parse_pack(&pack4).unwrap();
    assert_eq!(rp4.version, 3);
    assert_eq!(rp4.alg, PackAlg::Sha512);
    let hdrs4 = rp4.scan_entry_headers().unwrap();
    assert_eq!(hdrs4.len(), 1);
    assert_eq!(hdrs4[0].1, COMP_ZSTD);

    out.case(
        "v3-sha512-zstd",
        "SHA-512 v3 pack (alg=2, 64-byte digests, 80-byte index records) with one COMP_ZSTD (4) blob.",
    );
    out.kv("alg", b"sha512");
    out.kv("pack_name", name4.as_bytes());
    out.kv("obj_digest", id_512.digest());
    out.kv("obj_bytes", &b_512);
    out.kv("pack", &pack4);
    out.kv("idx", &idx4);

    out.write("../pqvcs-kernel/vectors/pack", "pack-v3.txt");
}

fn generate_delta() {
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
