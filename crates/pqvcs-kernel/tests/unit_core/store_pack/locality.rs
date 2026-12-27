use std::collections::HashMap;
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::{
    get_from_packs, write_pack_stream, COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW, ENTRY_CRC_LEN,
    ENTRY_HEADER_LEN, HEADER_LEN, TRAILER_LEN,
};
use pqvcs_kernel_test_support::unit_test_dir::TestDir;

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
