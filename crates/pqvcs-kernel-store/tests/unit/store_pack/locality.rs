use std::collections::HashMap;
use std::fs;

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::pack::{
    get_from_packs, write_pack_stream, COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW, ENTRY_CRC_LEN,
    ENTRY_HEADER_LEN, HEADER_LEN, TRAILER_LEN,
};
use pqvcs_kernel_store::FsStore;

#[test]
fn write_pack_stream_reads_once_in_caller_order_and_emits_sorted_index() {
    let dir_a = TestDir::new("pack-stream-det-a");
    let dir_b = TestDir::new("pack-stream-det-b");
    let packs_a = dir_a.path().join("packs");
    let packs_b = dir_b.path().join("packs");

    let mut payloads: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    let mut ids_a = Vec::new();
    for i in 0..32u8 {
        let content = if i % 2 == 0 {
            vec![i; 4096]
        } else {
            format!("stream-object-{i}").into_bytes()
        };
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        ids_a.push(id.clone());
        payloads.insert(id, encoded);
    }

    // Reverse digest order so stream order is explicitly out of hash order.
    ids_a.sort_by(|a, b| b.digest().cmp(a.digest()));
    let mut ids_b = ids_a.clone();
    ids_b.push(ids_a[0].clone()); // duplicate should be ignored keeping first occurrence

    let mut load_order_a = Vec::new();
    let sum_a = write_pack_stream(&packs_a, HashAlgorithm::Sha384, ids_a.clone(), |id| {
        load_order_a.push(id.clone());
        Ok(payloads.get(id).unwrap().clone())
    })
    .unwrap();

    let mut load_order_b = Vec::new();
    let sum_b = write_pack_stream(&packs_b, HashAlgorithm::Sha384, ids_b, |id| {
        load_order_b.push(id.clone());
        Ok(payloads.get(id).unwrap().clone())
    })
    .unwrap();

    assert_eq!(load_order_a, ids_a);
    assert_eq!(load_order_a, load_order_b);
    assert_eq!(sum_a.pack_path.file_name(), sum_b.pack_path.file_name());
    assert_eq!(
        fs::read(&sum_a.pack_path).unwrap(),
        fs::read(&sum_b.pack_path).unwrap()
    );
    let idx_bytes = fs::read(&sum_a.idx_path).unwrap();
    assert_eq!(idx_bytes, fs::read(&sum_b.idx_path).unwrap());

    // `.idx` records must remain strictly ascending by digest despite out-of-hash-order `.pack`.
    let record_len = 48 + 16;
    let table = &idx_bytes[HEADER_LEN..idx_bytes.len() - TRAILER_LEN];
    for i in 1..32 {
        let prev = &table[(i - 1) * record_len..(i - 1) * record_len + 48];
        let curr = &table[i * record_len..i * record_len + 48];
        assert!(prev < curr, "idx not strictly sorted at record {i}");
    }
    for (id, expected) in &payloads {
        assert_eq!(
            get_from_packs(&packs_a, id).unwrap(),
            Some(expected.clone())
        );
    }
}

#[test]
fn write_pack_stream_adjacent_revisions_delta_compress_even_past_window_size() {
    let dir = TestDir::new("pack-stream-locality-delta");
    let packs = dir.path().join("packs");

    let mut payloads: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    let mut ids = Vec::new();
    // 24 unrelated ~8 KiB blobs (exceeds 16-entry DeltaWindow).
    for i in 0..24usize {
        let mut content = Vec::with_capacity(8192);
        for line in 0..128usize {
            content.extend_from_slice(
                format!("unrelated_{i:03}_line_{line:03}_payload_data_abcdef\n").as_bytes(),
            );
        }
        let encoded = Blob { content }.encode().unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        ids.push(id.clone());
        payloads.insert(id, encoded);
    }

    let base_text: String = (0..128)
        .map(|l| format!("fn target_file_line_{l:03}(v: u64) -> u64 {{ v.wrapping_add({l}) }}\n"))
        .collect();
    let rev_new = Blob {
        content: format!("{base_text}// latest revision\n").into_bytes(),
    }
    .encode()
    .unwrap();
    let rev_old = Blob {
        content: format!("{base_text}// older revision\n").into_bytes(),
    }
    .encode()
    .unwrap();
    let id_new = ObjectId::of_encoded(HashAlgorithm::Sha384, &rev_new);
    let id_old = ObjectId::of_encoded(HashAlgorithm::Sha384, &rev_old);
    payloads.insert(id_new.clone(), rev_new.clone());
    payloads.insert(id_old.clone(), rev_old.clone());
    ids.push(id_new.clone());
    ids.push(id_old.clone());

    let summary = write_pack_stream(&packs, HashAlgorithm::Sha384, ids, |id| {
        Ok(payloads.get(id).unwrap().clone())
    })
    .unwrap();

    let pack_bytes = fs::read(&summary.pack_path).unwrap();
    let body_len = pack_bytes.len() - TRAILER_LEN;
    let mut pos = HEADER_LEN;
    let mut last_comp = 0u8;
    while pos < body_len {
        last_comp = pack_bytes[pos];
        let stored_len =
            u32::from_be_bytes(pack_bytes[pos + 5..pos + 9].try_into().unwrap()) as usize;
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
    }
    assert!(
        last_comp == COMP_OFS_DELTA_RAW || last_comp == COMP_OFS_DELTA_LZ4,
        "expected older revision to delta-compress against adjacent newer revision, got comp={last_comp}"
    );
    assert_eq!(get_from_packs(&packs, &id_new).unwrap(), Some(rev_new));
    assert_eq!(get_from_packs(&packs, &id_old).unwrap(), Some(rev_old));
}

#[test]
fn consolidate_packs_preserves_caller_locality_order_matching_pack_prepared_objects() {
    let dir_consolidated = TestDir::new("pack-consolidate-locality-order");
    let dir_prepared = TestDir::new("pack-prepared-locality-order");
    let dir_pack_order = TestDir::new("pack-consolidate-pack-order");
    let store_consolidated = FsStore::new(dir_consolidated.path(), HashAlgorithm::Sha384);
    let store_prepared = FsStore::new(dir_prepared.path(), HashAlgorithm::Sha384);
    let store_pack_order = FsStore::new(dir_pack_order.path(), HashAlgorithm::Sha384);

    // Build 4 revisions of 32 distinct files (> DELTA_WINDOW_SIZE=16 apart when
    // listed pack-by-pack) so cross-pack revisions delta-compress when the
    // caller passes locality-ordered IDs (revisions of the same slot adjacent).
    let groups = 4usize;
    let slots = 32usize;
    let mut rng_state = 0x5041_434B_u64;
    let mut next_u64 = || {
        rng_state = rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let templates: Vec<Vec<String>> = (0..slots)
        .map(|slot| {
            (0..96usize)
                .map(|line| {
                    format!(
                        "module_{slot:03} record_{line:03} token_{:016x}\n",
                        next_u64()
                    )
                })
                .collect()
        })
        .collect();

    let mut grouped_payloads: Vec<Vec<Vec<u8>>> = Vec::with_capacity(groups);
    for rev in 0..groups {
        let mut group = Vec::with_capacity(slots);
        for (slot, tmpl) in templates.iter().enumerate() {
            let mut doc = String::new();
            let edit_line = usize::try_from(next_u64() % 96).unwrap_or(0);
            for (line_idx, line) in tmpl.iter().enumerate() {
                if line_idx == edit_line {
                    doc.push_str(&format!(
                        "module_{slot:03} rev_{rev:02} edit_{line_idx:03} {:016x}\n",
                        next_u64()
                    ));
                } else {
                    doc.push_str(line);
                }
            }
            group.push(
                Blob {
                    content: doc.into_bytes(),
                }
                .encode()
                .unwrap(),
            );
        }
        grouped_payloads.push(group);
    }

    let mut grouped_ids: Vec<Vec<ObjectId>> = Vec::with_capacity(groups);
    let mut pack_by_pack_ids = Vec::new();
    let mut expected = Vec::new();

    for group in &grouped_payloads {
        let mut group_ids = Vec::with_capacity(group.len());
        for encoded in group {
            let id_a = store_consolidated.put(encoded).unwrap();
            let id_b = store_prepared.put(encoded).unwrap();
            let id_c = store_pack_order.put(encoded).unwrap();
            assert_eq!(id_a, id_b);
            assert_eq!(id_a, id_c);
            group_ids.push(id_a.clone());
            expected.push((id_a, encoded.clone()));
        }
        store_consolidated.pack_objects(&group_ids).unwrap();
        store_consolidated.remove_loose_objects(&group_ids).unwrap();
        store_pack_order.pack_objects(&group_ids).unwrap();
        store_pack_order.remove_loose_objects(&group_ids).unwrap();
        pack_by_pack_ids.extend(group_ids.iter().cloned());
        grouped_ids.push(group_ids);
    }

    // Locality order: revisions of each slot are adjacent.
    let mut locality_order_ids = Vec::with_capacity(groups * slots);
    for slot in 0..slots {
        for group_ids in &grouped_ids {
            locality_order_ids.push(group_ids[slot].clone());
        }
    }

    let prepared_pack = store_prepared
        .pack_prepared_objects(Vec::new(), &locality_order_ids)
        .unwrap();
    let consolidated_locality = store_consolidated
        .consolidate_packs(Vec::new(), &locality_order_ids)
        .unwrap();
    let consolidated_pack_order = store_pack_order
        .consolidate_packs(Vec::new(), &pack_by_pack_ids)
        .unwrap();

    assert_eq!(consolidated_locality.packs_removed, groups as u64);
    assert_eq!(consolidated_pack_order.packs_removed, groups as u64);
    assert_eq!(
        consolidated_locality.pack.pack_path.file_name(),
        prepared_pack.pack_path.file_name(),
        "consolidate_packs must preserve caller locality order and match pack_prepared_objects deterministically"
    );
    assert_eq!(
        std::fs::read(&consolidated_locality.pack.pack_path).unwrap(),
        std::fs::read(&prepared_pack.pack_path).unwrap(),
        "consolidate_packs must produce byte-identical pack bytes to pack_prepared_objects for the same caller order"
    );
    assert!(
        consolidated_locality.pack.pack_bytes * 10 < consolidated_pack_order.pack.pack_bytes * 6,
        "expected locality-ordered consolidate_packs ({}) to be significantly smaller than pack-by-pack order ({})",
        consolidated_locality.pack.pack_bytes,
        consolidated_pack_order.pack.pack_bytes
    );

    for (id, bytes) in &expected {
        assert_eq!(store_consolidated.get(id).unwrap(), *bytes);
        assert_eq!(store_pack_order.get(id).unwrap(), *bytes);
    }
}
