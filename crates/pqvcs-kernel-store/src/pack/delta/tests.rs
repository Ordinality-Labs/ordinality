use super::{
    apply_delta, emit_inserts, encoded_insert_len, DeltaIndex, BUCKET_SLOTS, PREFILTER_ANCHORS,
    PREFILTER_MIN_ANCHOR_HITS, PREFILTER_MIN_TARGET_LEN,
};
use pqvcs_kernel::object::{chunk_header, CHUNK_HEADER_LEN};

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
        .encode(&base, &target, target.len() * 2, 0)
        .expect("expected delta to encode with generous budget");
    let exact_len = full.len();

    // Exact budget must succeed and reconstruct identically.
    let exact = index
        .encode(&base, &target, exact_len, 0)
        .expect("exact max_delta_len must not falsely abort");
    assert_eq!(exact, full);
    assert_eq!(apply_delta(&base, &exact, target.len()).unwrap(), target);

    // One byte tighter than exact budget must reject cleanly.
    assert!(index.encode(&base, &target, exact_len - 1, 0).is_none());

    // Tight budget smaller than the leading literal prefix must abort inside the loop.
    assert!(index.encode(&base, &target, 128, 0).is_none());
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
                index.has_anchor_match(&base, &target, 0),
                "prefilter missed shift={shift} stride={} base_len={base_len}",
                index.stride
            );
            let delta = index
                .encode(&base, &target, target.len() / 2, 0)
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

    assert!(!index.has_anchor_match(&base, &unrelated, 0));
    assert!(index
        .encode(&base, &unrelated, unrelated.len(), 0)
        .is_none());

    // Targets smaller than PREFILTER_MIN_TARGET_LEN bypass the pre-filter so short
    // shared runs still delta-encode.
    let small_base = pseudo_random_bytes(0x1234, PREFILTER_MIN_TARGET_LEN - 1);
    let mut small_target = pseudo_random_bytes(0x5678, PREFILTER_MIN_TARGET_LEN - 1);
    small_target[40..104].copy_from_slice(&small_base[40..104]);
    let small_index = DeltaIndex::new(&small_base);
    assert!(small_index.has_anchor_match(&small_base, &small_target, 0));
    let delta = small_index
        .encode(&small_base, &small_target, small_target.len(), 0)
        .expect("small target should bypass prefilter and delta-encode");
    assert_eq!(
        apply_delta(&small_base, &delta, small_target.len()).unwrap(),
        small_target
    );
}

#[test]
fn prefilter_rejects_unrelated_domain_tagged_chunks() {
    let base = domain_tagged_chunk(&pseudo_random_bytes(0xCAFE, 8_192));
    let unrelated = domain_tagged_chunk(&pseudo_random_bytes(0xBEEF, 8_192));
    assert_eq!(&base[..CHUNK_HEADER_LEN], &unrelated[..CHUNK_HEADER_LEN]);

    let index = DeltaIndex::new(&base);
    assert!(!index.has_anchor_match(&base, &unrelated, CHUNK_HEADER_LEN));
    assert!(index
        .encode(&base, &unrelated, unrelated.len(), CHUNK_HEADER_LEN)
        .is_none());

    // Even when an unrelated payload happens to embed the literal domain-tag header
    // bytes at interior anchor positions, candidate base offsets before payload_start
    // (such as offset 0) must not trigger a false match.
    let mut payload_with_header = pseudo_random_bytes(0xD00D, 8_192);
    for pos in (0..payload_with_header.len() - CHUNK_HEADER_LEN).step_by(256) {
        payload_with_header[pos..pos + CHUNK_HEADER_LEN].copy_from_slice(&base[..CHUNK_HEADER_LEN]);
    }
    let header_echo = domain_tagged_chunk(&payload_with_header);
    assert!(!index.has_anchor_match(&base, &header_echo, CHUNK_HEADER_LEN));
    assert!(index
        .encode(&base, &header_echo, header_echo.len(), CHUNK_HEADER_LEN)
        .is_none());
}

#[test]
fn prefilter_accepts_shifted_and_edited_domain_tagged_chunks() {
    for (payload_len, seed) in [(8_192usize, 0xAAAAu64), (262_144usize, 0xBBBBu64)] {
        let base_payload = pseudo_random_bytes(seed, payload_len);
        let base = domain_tagged_chunk(&base_payload);
        let index = DeltaIndex::new(&base);
        assert!(index.stride >= 4);

        for shift in 1..index.stride {
            let mut shifted_payload = vec![0x5Au8; shift];
            shifted_payload.extend_from_slice(&base_payload[..payload_len - shift]);
            let target = domain_tagged_chunk(&shifted_payload);

            assert!(
                index.has_anchor_match(&base, &target, CHUNK_HEADER_LEN),
                "prefilter missed domain-tagged shift={shift} stride={} payload_len={payload_len}",
                index.stride
            );
            let delta = index
                .encode(&base, &target, target.len() / 2, CHUNK_HEADER_LEN)
                .expect("shifted domain-tagged chunk should delta-encode");
            assert!(
                delta.len() < 128,
                "expected tiny delta for shifted domain-tagged chunk, got {} bytes",
                delta.len()
            );
            assert_eq!(apply_delta(&base, &delta, target.len()).unwrap(), target);
        }

        // Edited payload with a different length (changing the 4-byte BE length prefix)
        // must still match interior anchors and round-trip cleanly.
        let mut edited_payload = base_payload.clone();
        edited_payload.splice(1_024..1_088, vec![0xCCu8; 192]);
        let edited = domain_tagged_chunk(&edited_payload);
        assert!(index.has_anchor_match(&base, &edited, CHUNK_HEADER_LEN));
        let delta = index
            .encode(&base, &edited, edited.len() / 2, CHUNK_HEADER_LEN)
            .expect("edited domain-tagged chunk should delta-encode");
        assert_eq!(apply_delta(&base, &delta, edited.len()).unwrap(), edited);
    }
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

#[test]
fn prefilter_rejects_unrelated_structured_blobs_sharing_single_token_but_accepts_revisions() {
    let payload_len = 8_192usize;
    let mut base_payload = pseudo_random_bytes(0x1111_2222, payload_len);
    let mut unrelated_payload = pseudo_random_bytes(0x3333_4444, payload_len);

    // Plant one identical 8-byte token in `base` (at a stride-aligned byte offset
    // in the full `base` buffer) and at an exact interior anchor position of
    // `unrelated` so a single-hit prefilter would have accepted it.
    let shared_token = *b"TOK_0001";
    let mut base = domain_tagged_chunk(&base_payload);
    let stride = (base.len() / 32_768).max(4);
    let base_token_pos = ((CHUNK_HEADER_LEN + 1_024) / stride) * stride;
    base[base_token_pos..base_token_pos + 8].copy_from_slice(&shared_token);
    base_payload.copy_from_slice(&base[CHUNK_HEADER_LEN..]);

    let index = DeltaIndex::new(&base);
    assert_eq!(index.stride, stride);
    let max_t = (CHUNK_HEADER_LEN + payload_len).saturating_sub(8);
    let probe_span = index.stride.clamp(1, 64);
    let usable_max = max_t.saturating_sub(probe_span.saturating_sub(1));
    let span = usable_max.saturating_sub(CHUNK_HEADER_LEN);
    let first_anchor_in_payload = span / (PREFILTER_ANCHORS + 1);
    unrelated_payload[first_anchor_in_payload..first_anchor_in_payload + 8]
        .copy_from_slice(&shared_token);

    let unrelated = domain_tagged_chunk(&unrelated_payload);
    let hits = index.anchor_match_count(&base, &unrelated, CHUNK_HEADER_LEN);
    assert_eq!(
        hits, 1,
        "expected exactly one shared anchor hit for single shared 8-byte token"
    );
    assert!(hits < PREFILTER_MIN_ANCHOR_HITS);
    assert!(!index.has_anchor_match(&base, &unrelated, CHUNK_HEADER_LEN));
    assert!(index
        .encode(&base, &unrelated, unrelated.len(), CHUNK_HEADER_LEN)
        .is_none());

    // Shifted revision must pass multi-anchor scoring, delta-encode, and round-trip.
    let shift = 3usize;
    let mut shifted_payload = vec![b'X'; shift];
    shifted_payload.extend_from_slice(&base_payload[..payload_len - shift]);
    let shifted = domain_tagged_chunk(&shifted_payload);
    assert!(
        index.anchor_match_count(&base, &shifted, CHUNK_HEADER_LEN) >= PREFILTER_MIN_ANCHOR_HITS
    );
    let shifted_delta = index
        .encode(&base, &shifted, shifted.len() / 2, CHUNK_HEADER_LEN)
        .expect("shifted revision should delta-encode");
    assert_eq!(
        apply_delta(&base, &shifted_delta, shifted.len()).unwrap(),
        shifted
    );

    // Edited revision must also pass multi-anchor scoring, delta-encode, and round-trip.
    let mut edited_payload = base_payload.clone();
    edited_payload.splice(2_048..2_112, vec![b'E'; 128]);
    let edited = domain_tagged_chunk(&edited_payload);
    assert!(
        index.anchor_match_count(&base, &edited, CHUNK_HEADER_LEN) >= PREFILTER_MIN_ANCHOR_HITS
    );
    let edited_delta = index
        .encode(&base, &edited, edited.len() / 2, CHUNK_HEADER_LEN)
        .expect("edited revision should delta-encode");
    assert_eq!(
        apply_delta(&base, &edited_delta, edited.len()).unwrap(),
        edited
    );
}
