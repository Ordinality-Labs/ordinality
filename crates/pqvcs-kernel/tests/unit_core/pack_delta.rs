use pqvcs_kernel::store::pack::delta::{
    apply_delta, emit_inserts, encoded_insert_len, DeltaError, DeltaIndex, BUCKET_SLOTS,
    PREFILTER_MIN_TARGET_LEN,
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
fn encoded_insert_len_matches_emit_inserts_wire_size() {
    for len in [0usize, 1, 2, 126, 127, 128, 254, 255, 1024] {
        let literals = vec![0xAB; len];
        let mut out = Vec::new();
        emit_inserts(&mut out, &literals);
        assert_eq!(encoded_insert_len(len), out.len(), "len={len}");
    }
}

#[test]
fn encode_early_aborts_on_exact_literal_budget_without_false_rejections() {
    // Base and target share a matching region after a literal prefix and also have a
    // trailing literal run, exercising both in-loop and trailing literal budget checks.
    let mut base = pseudo_random_bytes(0x1111, 2048);
    let shared = pseudo_random_bytes(0x2222, 512);
    base[600..1112].copy_from_slice(&shared);

    let mut target = pseudo_random_bytes(0x3333, 2048);
    // Place shared block at a non-stride-aligned offset so backward extension is exercised.
    target[603..1115].copy_from_slice(&shared);

    let index = DeltaIndex::new(&base);
    let full = index
        .encode(&base, &target, target.len() * 2)
        .expect("expected delta to encode with generous budget");
    let exact_len = full.len();

    // Exact budget must succeed and reconstruct identically.
    let exact = index
        .encode(&base, &target, exact_len)
        .expect("exact max_delta_len must not falsely abort");
    assert_eq!(exact, full);
    let applied: Result<Vec<u8>, DeltaError> = apply_delta(&base, &exact, target.len());
    assert_eq!(applied.unwrap(), target);

    // One byte tighter than exact budget must reject cleanly.
    assert!(index.encode(&base, &target, exact_len - 1).is_none());

    // Tight budget smaller than the leading literal prefix must abort inside the loop.
    assert!(index.encode(&base, &target, 128).is_none());
}

#[test]
fn prefilter_accepts_shifted_offset_versioned_chunks() {
    // Test both stride=4 (8 KiB base) and stride=8 (256 KiB base).
    for (base_len, seed) in [(8_192usize, 0xAAAAu64), (262_144usize, 0xBBBBu64)] {
        let base = pseudo_random_bytes(seed, base_len);
        let index = DeltaIndex::new(&base);
        assert!(index.stride >= 4);

        for shift in 1..index.stride {
            let mut target = vec![0x5Au8; shift];
            target.extend_from_slice(&base[..base_len - shift]);

            assert!(
                index.has_anchor_match(&base, &target),
                "prefilter missed shift={shift} stride={} base_len={base_len}",
                index.stride
            );
            let delta = index
                .encode(&base, &target, target.len() / 2)
                .expect("shifted versioned chunk should delta-encode");
            assert!(
                delta.len() < 128,
                "expected tiny delta for shifted chunk, got {} bytes",
                delta.len()
            );
            assert_eq!(apply_delta(&base, &delta, target.len()).unwrap(), target);
        }
    }
}

#[test]
fn prefilter_rejects_unrelated_random_chunks_and_skips_small_targets() {
    let base = pseudo_random_bytes(0xCAFE, 8_192);
    let unrelated = pseudo_random_bytes(0xBEEF, 8_192);
    let index = DeltaIndex::new(&base);

    assert!(!index.has_anchor_match(&base, &unrelated));
    assert!(index.encode(&base, &unrelated, unrelated.len()).is_none());

    // Targets smaller than PREFILTER_MIN_TARGET_LEN bypass the pre-filter so short
    // shared runs still delta-encode.
    let small_base = pseudo_random_bytes(0x1234, PREFILTER_MIN_TARGET_LEN - 1);
    let mut small_target = pseudo_random_bytes(0x5678, PREFILTER_MIN_TARGET_LEN - 1);
    small_target[40..104].copy_from_slice(&small_base[40..104]);
    let small_index = DeltaIndex::new(&small_base);
    assert!(small_index.has_anchor_match(&small_base, &small_target));
    let delta = small_index
        .encode(&small_base, &small_target, small_target.len())
        .expect("small target should bypass prefilter and delta-encode");
    assert_eq!(
        apply_delta(&small_base, &delta, small_target.len()).unwrap(),
        small_target
    );
}

#[test]
fn memory_bytes_reports_allocated_bucket_capacity() {
    let empty = DeltaIndex::new(&[]);
    assert_eq!(empty.memory_bytes(), 0);

    let buf = pseudo_random_bytes(0x4242, 65_536);
    let index = DeltaIndex::new(&buf);
    assert_eq!(
        index.memory_bytes(),
        index.buckets.capacity() * std::mem::size_of::<[u32; BUCKET_SLOTS]>()
    );
    assert!(index.memory_bytes() >= 16_384 * std::mem::size_of::<[u32; BUCKET_SLOTS]>());
}
