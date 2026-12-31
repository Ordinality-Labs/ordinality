use super::{
    build_window_key, encode_delta_payload, size_bucket, DeltaWindow, PackVersion, WindowKey,
    COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW, MAX_WINDOW_TOTAL_BYTES, OFS_DELTA_HEADER_LEN,
    OFS_DELTA_LZ4_HEADER_LEN,
};
use crate::pack::delta::{apply_delta, DeltaIndex};
use crate::pack::window::{domain_payload_start, DeltaCodec};
use pqvcs_kernel::encoding::DomainTag;
use pqvcs_kernel::object::{chunk_header, content_header_len, CHUNK_HEADER_LEN};

fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(bytes.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn domain_tagged_chunk(payload: &[u8]) -> Vec<u8> {
    let header = chunk_header(payload.len()).expect("chunk payload fits in u32");
    let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    out
}

#[test]
fn selected_delta_single_pass_lz4_and_raw_framing_parity() {
    let base = pseudo_random_bytes(0xA1A1, 16_384);
    let key = WindowKey {
        tag: b"blob".to_vec(),
        size_bucket: size_bucket(base.len()),
    };

    let mut window = DeltaWindow::new();
    window.insert(key.clone(), 100, 0, base.clone());

    // 1. Target with a repetitive literal tail so LZ4 delta beats raw delta.
    let mut target_lz4 = base.clone();
    target_lz4[8_000..8_512].fill(b'Q');
    let entry_offset_lz4 = 2_000u64;
    let selected_lz4 = window
        .find_best_delta(
            &key,
            &target_lz4,
            entry_offset_lz4,
            target_lz4.len(),
            DeltaCodec::Lz4,
        )
        .expect("expected LZ4 delta selection");
    assert_eq!(selected_lz4.comp, COMP_OFS_DELTA_LZ4);
    assert_eq!(selected_lz4.base_ref, 100);
    assert_eq!(selected_lz4.depth, 1);

    let rel_offset_lz4 = entry_offset_lz4 - selected_lz4.base_ref;
    let (comp_lz4, framed_lz4) = encode_delta_payload(&selected_lz4, rel_offset_lz4).unwrap();
    assert_eq!(comp_lz4, COMP_OFS_DELTA_LZ4);
    assert_eq!(
        framed_lz4.len(),
        OFS_DELTA_LZ4_HEADER_LEN + selected_lz4.body.len()
    );
    assert_eq!(
        u64::from_be_bytes(framed_lz4[..8].try_into().unwrap()),
        rel_offset_lz4
    );
    let raw_delta_len = u32::from_be_bytes(framed_lz4[8..12].try_into().unwrap()) as usize;
    assert_eq!(raw_delta_len, selected_lz4.raw_delta_len);
    let decompressed = lz4_flex::block::decompress(&framed_lz4[12..], raw_delta_len).unwrap();
    assert_eq!(
        apply_delta(&base, &decompressed, target_lz4.len()).unwrap(),
        target_lz4
    );

    // 2. Target with a tiny single-byte edit so raw delta (< 32 bytes) wins.
    let mut target_raw = base.clone();
    target_raw[4_096] ^= 0xFF;
    let entry_offset_raw = 3_000u64;
    let selected_raw = window
        .find_best_delta(
            &key,
            &target_raw,
            entry_offset_raw,
            target_raw.len(),
            DeltaCodec::Lz4,
        )
        .expect("expected raw delta selection");
    assert_eq!(selected_raw.comp, COMP_OFS_DELTA_RAW);

    let rel_offset_raw = entry_offset_raw - selected_raw.base_ref;
    let (comp_raw, framed_raw) = encode_delta_payload(&selected_raw, rel_offset_raw).unwrap();
    assert_eq!(comp_raw, COMP_OFS_DELTA_RAW);
    assert_eq!(
        framed_raw.len(),
        OFS_DELTA_HEADER_LEN + selected_raw.body.len()
    );
    assert_eq!(
        u64::from_be_bytes(framed_raw[..8].try_into().unwrap()),
        entry_offset_raw - 100
    );
    assert_eq!(
        apply_delta(&base, &framed_raw[8..], target_raw.len()).unwrap(),
        target_raw
    );
}

#[test]
fn delta_window_rejects_unrelated_domain_tagged_chunks_and_encodes_versioned_chunks() {
    let base_payload = pseudo_random_bytes(0x5150, 8_192);
    let base = domain_tagged_chunk(&base_payload);
    assert_eq!(domain_payload_start(&base), CHUNK_HEADER_LEN);

    let mut blob_sample = Vec::from(b"pqvcs/blob/v1\0\x00\x00\x00\x04test".as_slice());
    assert_eq!(
        domain_payload_start(&blob_sample),
        content_header_len(DomainTag::BLOB)
    );
    blob_sample.fill(b'A');
    assert_eq!(domain_payload_start(&blob_sample), 0);

    let key = build_window_key(&base, PackVersion::V2).expect("chunk should build a v2 window key");
    let mut window = DeltaWindow::new();
    window.insert(key.clone(), 1_000, 0, base.clone());

    // Unrelated 8 KiB chunk sharing the exact 19-byte canonical chunk header must be rejected.
    let unrelated = domain_tagged_chunk(&pseudo_random_bytes(0x9999, 8_192));
    assert_eq!(&base[..CHUNK_HEADER_LEN], &unrelated[..CHUNK_HEADER_LEN]);
    assert!(window
        .find_best_delta(&key, &unrelated, 10_000, unrelated.len(), DeltaCodec::Lz4)
        .is_none());

    // Shifted versioned chunk sharing payload bytes must still delta-encode and round-trip.
    let mut shifted_payload = vec![0x33u8; 3];
    shifted_payload.extend_from_slice(&base_payload[..base_payload.len() - 3]);
    let shifted = domain_tagged_chunk(&shifted_payload);
    let selected = window
        .find_best_delta(&key, &shifted, 20_000, shifted.len(), DeltaCodec::Lz4)
        .expect("shifted domain-tagged chunk should delta-encode");
    let raw_delta = match selected.comp {
        COMP_OFS_DELTA_RAW => selected.body,
        COMP_OFS_DELTA_LZ4 => {
            lz4_flex::block::decompress(&selected.body, selected.raw_delta_len).unwrap()
        }
        other => panic!("unexpected delta compression mode {other}"),
    };
    assert_eq!(
        apply_delta(&base, &raw_delta, shifted.len()).unwrap(),
        shifted
    );
}

#[test]
fn delta_window_eviction_accounts_for_index_memory_under_cap() {
    let mut window = DeltaWindow::new();
    let raw_len = 65_536usize;
    let sample = pseudo_random_bytes(0x7777, raw_len);
    let index_bytes = DeltaIndex::new(&sample).memory_bytes();
    assert!(index_bytes > raw_len);

    // 1. Insert 64 distinct-bucket 64 KiB entries with no lookups:
    // lazy indexing must skip DeltaIndex creation for singleton buckets,
    // retaining only raw bytes (4 MiB < 16 MiB).
    for i in 0..64u64 {
        let key = WindowKey {
            tag: format!("tag-{i:02}").into_bytes(),
            size_bucket: size_bucket(raw_len),
        };
        window.insert(key, 1_000 + i * 1_000, 0, sample.clone());
        assert!(
            window.total_bytes() <= MAX_WINDOW_TOTAL_BYTES,
            "window exceeded cap at entry {i}: total_bytes={}",
            window.total_bytes()
        );
    }
    assert_eq!(window.indexed_count(), 0);
    assert_eq!(window.retained_count(), 64);
    assert_eq!(window.total_bytes(), 64 * raw_len);
    assert_eq!(window.total_bytes(), window.computed_bytes());

    // 2. Triggering lookups on each bucket lazily materializes DeltaIndex tables
    // (raw + DeltaIndex = 20 MiB > 16 MiB), forcing FIFO eviction under MAX_WINDOW_TOTAL_BYTES.
    let mut probe = sample.clone();
    probe[128] ^= 0x55;
    for i in 0..64u64 {
        let key = WindowKey {
            tag: format!("tag-{i:02}").into_bytes(),
            size_bucket: size_bucket(raw_len),
        };
        let _ = window.find_best_delta(&key, &probe, 100_000 + i, probe.len(), DeltaCodec::Zstd);
        assert!(
            window.total_bytes() <= MAX_WINDOW_TOTAL_BYTES,
            "window exceeded cap on lazy index lookup {i}: total_bytes={}",
            window.total_bytes()
        );
    }

    let retained_count = window.retained_count();
    let computed_bytes = window.computed_bytes();
    assert_eq!(window.total_bytes(), computed_bytes);
    assert!(window.indexed_count() > 0);
    assert!(
        retained_count < 64,
        "expected eviction due to lazily built DeltaIndex memory, retained {retained_count}"
    );
    assert!(retained_count > 0);

    // 3. Single entry whose raw + index exceeds the window cap must not retain an
    // oversized DeltaIndex on lookup, and raw > cap must be skipped on insert.
    let tight_cap = raw_len + index_bytes - 1;
    let mut tight_window = DeltaWindow::with_max_total_bytes(tight_cap);
    let key = WindowKey {
        tag: b"oversized".to_vec(),
        size_bucket: size_bucket(raw_len),
    };
    tight_window.insert(key.clone(), 1_000, 0, sample.clone());
    assert_eq!(tight_window.total_bytes(), raw_len);
    assert!(tight_window
        .find_best_delta(&key, &probe, 2_000, probe.len(), DeltaCodec::Zstd)
        .is_none());
    assert_eq!(tight_window.indexed_count(), 0);
    assert!(tight_window.total_bytes() <= tight_cap);

    let mut raw_oversized_window = DeltaWindow::with_max_total_bytes(raw_len - 1);
    raw_oversized_window.insert(key, 1_000, 0, sample);
    assert_eq!(raw_oversized_window.total_bytes(), 0);
    assert!(raw_oversized_window.is_empty());
}

#[test]
fn default_worker_count_caps_at_four_and_skips_small_object_counts() {
    assert_eq!(super::default_worker_count_for(0, 16), 1);
    assert_eq!(super::default_worker_count_for(31, 16), 1);
    assert_eq!(super::default_worker_count_for(32, 1), 1);
    assert_eq!(super::default_worker_count_for(32, 2), 2);
    assert_eq!(super::default_worker_count_for(32, 4), 4);
    assert_eq!(super::default_worker_count_for(32, 8), 4);
    assert_eq!(super::default_worker_count_for(1_000, 64), 4);
    assert!(super::default_worker_count(1_000) <= 4);
}

#[test]
fn in_flight_budget_charges_raw_and_compressed_bytes_until_permit_drop() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let budget = Arc::new(super::InFlightBudget::new(1_000));
    let mut permit = budget.acquire(600).expect("initial raw acquire");
    assert_eq!(budget.in_flight(), 600);

    // Charge compressed payload bytes without blocking the worker.
    permit.charge_additional(350);
    assert_eq!(budget.in_flight(), 950);

    // A second acquire of 100 bytes exceeds 1_000 (950 + 100 > 1_000) and must
    // block until the first permit is dropped.
    let acquired = Arc::new(AtomicBool::new(false));
    let budget_t = Arc::clone(&budget);
    let acquired_t = Arc::clone(&acquired);
    let handle = std::thread::spawn(move || {
        let _second = budget_t.acquire(100).expect("second acquire after drop");
        acquired_t.store(true, Ordering::Release);
    });

    std::thread::sleep(Duration::from_millis(20));
    assert!(
        !acquired.load(Ordering::Acquire),
        "producer should block while raw + compressed bytes exceed budget"
    );

    drop(permit);
    handle.join().expect("second acquire thread");
    assert!(acquired.load(Ordering::Acquire));
    assert_eq!(budget.in_flight(), 0);
}
