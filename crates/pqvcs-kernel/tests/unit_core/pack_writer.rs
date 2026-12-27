use pqvcs_kernel::store::pack::delta::{apply_delta, DeltaIndex};
use pqvcs_kernel::store::pack::writer::{
    encode_delta_payload, size_bucket, DeltaWindow, SelectedDelta, WindowKey,
    MAX_WINDOW_TOTAL_BYTES,
};
use pqvcs_kernel::store::pack::{
    COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW, OFS_DELTA_HEADER_LEN, OFS_DELTA_LZ4_HEADER_LEN,
};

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
    let selected_lz4: SelectedDelta = window
        .find_best_delta(&key, &target_lz4, entry_offset_lz4, target_lz4.len())
        .expect("expected LZ4 delta selection");
    assert_eq!(selected_lz4.comp, COMP_OFS_DELTA_LZ4);
    assert_eq!(selected_lz4.rel_offset, entry_offset_lz4 - 100);
    assert_eq!(selected_lz4.depth, 1);

    let (comp_lz4, framed_lz4) = encode_delta_payload(&selected_lz4).unwrap();
    assert_eq!(comp_lz4, COMP_OFS_DELTA_LZ4);
    assert_eq!(
        framed_lz4.len(),
        OFS_DELTA_LZ4_HEADER_LEN + selected_lz4.body.len()
    );
    assert_eq!(
        u64::from_be_bytes(framed_lz4[..8].try_into().unwrap()),
        selected_lz4.rel_offset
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
        .find_best_delta(&key, &target_raw, entry_offset_raw, target_raw.len())
        .expect("expected raw delta selection");
    assert_eq!(selected_raw.comp, COMP_OFS_DELTA_RAW);

    let (comp_raw, framed_raw) = encode_delta_payload(&selected_raw).unwrap();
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
fn delta_window_eviction_accounts_for_index_memory_under_cap() {
    let mut window = DeltaWindow::new();
    let raw_len = 65_536usize;
    let sample = pseudo_random_bytes(0x7777, raw_len);
    let index_bytes = DeltaIndex::new(&sample).memory_bytes();
    assert!(index_bytes > raw_len);

    // Insert 64 distinct-bucket 64 KiB entries: raw bytes = 4 MiB (< 16 MiB),
    // but raw + DeltaIndex = 20 MiB (> 16 MiB), forcing eviction under MAX_WINDOW_TOTAL_BYTES.
    for i in 0..64u64 {
        let key = WindowKey {
            tag: format!("tag-{i:02}").into_bytes(),
            size_bucket: size_bucket(raw_len),
        };
        window.insert(key, 1_000 + i * 1_000, 0, sample.clone());
        assert!(
            window.total_bytes <= MAX_WINDOW_TOTAL_BYTES,
            "window exceeded cap at entry {i}: total_bytes={}",
            window.total_bytes
        );
    }

    let retained_count = window.retained_count();
    let computed_bytes = window.computed_retained_bytes();
    assert_eq!(window.total_bytes, computed_bytes);
    assert!(
        retained_count < 64,
        "expected eviction due to DeltaIndex memory, retained {retained_count}"
    );
    assert!(retained_count > 0);

    // Single entry whose raw + index exceeds the window cap must be skipped cleanly.
    let tight_cap = raw_len + index_bytes - 1;
    let mut tight_window = DeltaWindow::with_max_total_bytes(tight_cap);
    let key = WindowKey {
        tag: b"oversized".to_vec(),
        size_bucket: size_bucket(raw_len),
    };
    tight_window.insert(key, 1_000, 0, sample);
    assert_eq!(tight_window.total_bytes, 0);
    assert!(tight_window.is_empty());
}
