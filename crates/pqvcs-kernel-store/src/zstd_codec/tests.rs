use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::object::{Blob, Chunk};

use super::{
    compress_pack, compress_pack_base, decompress_exact_io, COMPRESSED_MAGIC_PREFIXES,
    PREFIX_PROBE_LEN, PREFIX_PROBE_THRESHOLD,
};

fn deterministic_incompressible(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(len);
    if let Some(first) = out.first_mut() {
        // Avoid accidentally colliding with any compressed magic prefix.
        *first = b'X';
    }
    out
}

#[test]
fn compress_pack_runs_concurrently_across_threads_and_roundtrips() {
    let payload = b"ordinality-pack-zstd-tls-test-payload-".repeat(256);
    let expected = compress_pack(&payload).expect("single compress");

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let payload = payload.as_slice();
            let expected = expected.as_slice();
            scope.spawn(move || {
                for _ in 0..8 {
                    let compressed = compress_pack(payload).expect("compress payload");
                    assert_eq!(compressed, expected);
                    assert_eq!(
                        decompress_exact_io(&compressed, payload.len()).expect("decompress"),
                        payload
                    );
                }
            });
        }
    });
}

#[test]
fn compress_pack_base_skips_compressed_magic_for_canonical_blobs_and_chunks() {
    for (idx, magic) in COMPRESSED_MAGIC_PREFIXES.iter().enumerate() {
        // Append highly compressible trailing bytes so compression would easily
        // shrink the object if the magic check did not short-circuit first.
        let mut content = magic.to_vec();
        content.extend(std::iter::repeat_n(b'A', 4096));

        let blob = Blob {
            content: content.clone(),
        }
        .encode()
        .expect("encode blob");
        assert!(
            compress_pack(&blob).expect("raw compress blob").len() < blob.len(),
            "sanity check: blob with magic #{idx} would shrink without magic guard"
        );
        assert!(
            compress_pack_base(&blob).is_none(),
            "blob with compressed magic #{idx} must bypass pack base compression"
        );

        let chunk = Chunk { content }.encode().expect("encode chunk");
        assert!(
            compress_pack(&chunk).expect("raw compress chunk").len() < chunk.len(),
            "sanity check: chunk with magic #{idx} would shrink without magic guard"
        );
        assert!(
            compress_pack_base(&chunk).is_none(),
            "chunk with compressed magic #{idx} must bypass pack base compression"
        );
    }
}

#[test]
fn compress_pack_base_rejects_high_entropy_prefix_above_probe_threshold() {
    // Payload > 16 KiB with an 8 KiB incompressible prefix and 16 KiB
    // compressible tail. Unconditional Zstd-L3 would shrink it to ~8.2 KiB,
    // so returning None proves the 8 KiB L1 prefix probe rejected it early.
    let mut content = deterministic_incompressible(PREFIX_PROBE_LEN, 0x1234_5678_9ABC_DEF0);
    content.extend(std::iter::repeat_n(b'B', 16 * 1024));
    assert!(content.len() > PREFIX_PROBE_THRESHOLD);

    let chunk = Chunk { content }.encode().expect("encode chunk");
    assert!(
        compress_pack(&chunk).expect("unconditional compress").len() < chunk.len(),
        "sanity check: hybrid chunk would shrink without prefix probe"
    );
    assert!(
        compress_pack_base(&chunk).is_none(),
        "payload above threshold with incompressible 8 KiB prefix must be rejected by probe"
    );
}

#[test]
fn compress_pack_base_compresses_small_and_large_compressible_payloads() {
    // Small (<= 16 KiB) hybrid payload: 4 KiB high-entropy prefix + 8 KiB
    // compressible tail. Bypasses the prefix probe because payload <= 16 KiB.
    let mut small_content = deterministic_incompressible(4 * 1024, 0x0FED_CBA9_8765_4321);
    small_content.extend(std::iter::repeat_n(b'C', 8 * 1024));
    assert!(small_content.len() <= PREFIX_PROBE_THRESHOLD);

    let small_blob = Blob {
        content: small_content,
    }
    .encode()
    .expect("encode small blob");
    let small_compressed =
        compress_pack_base(&small_blob).expect("small <= 16 KiB payload must compress");
    assert!(small_compressed.len() < small_blob.len());
    assert_eq!(
        decompress_exact_io(&small_compressed, small_blob.len()).expect("decompress small"),
        small_blob
    );

    // Exactly at threshold (16 KiB) compressible payload also bypasses probe.
    let at_threshold_blob = Blob {
        content: vec![b'D'; PREFIX_PROBE_THRESHOLD],
    }
    .encode()
    .expect("encode threshold blob");
    let threshold_compressed =
        compress_pack_base(&at_threshold_blob).expect("exact-threshold payload must compress");
    assert!(threshold_compressed.len() < at_threshold_blob.len());
    assert_eq!(
        decompress_exact_io(&threshold_compressed, at_threshold_blob.len())
            .expect("decompress threshold"),
        at_threshold_blob
    );

    // Large (> 16 KiB) compressible payload passes the 8 KiB probe and shrinks.
    let large_chunk = Chunk {
        content: b"ordinality-pack-v3-compressible-record-0123456789\n".repeat(1024),
    }
    .encode()
    .expect("encode large chunk");
    let large_compressed =
        compress_pack_base(&large_chunk).expect("large compressible chunk must compress");
    assert!(large_compressed.len() < large_chunk.len());
    assert_eq!(
        decompress_exact_io(&large_compressed, large_chunk.len()).expect("decompress large"),
        large_chunk
    );
}

#[test]
fn compress_pack_base_rejects_non_shrinking_buffers() {
    assert!(compress_pack_base(b"").is_none());
    assert!(compress_pack_base(b"a").is_none());
    assert!(compress_pack_base(b"tiny").is_none());

    // Small incompressible payload (<= 16 KiB) bypasses the prefix probe and
    // fails the bounded `raw.len() - 1` buffer check.
    let small_random = Blob {
        content: deterministic_incompressible(4096, 0xCAFE_BABE_DEAD_BEEF),
    }
    .encode()
    .expect("encode small random blob");
    assert!(compress_pack_base(&small_random).is_none());
}

#[test]
fn compress_pack_base_runs_concurrently_across_threads_and_roundtrips() {
    let compressible = Chunk {
        content: b"ordinality-pack-base-zstd-tls-concurrent-test-".repeat(600),
    }
    .encode()
    .expect("encode compressible chunk");
    let incompressible = Chunk {
        content: deterministic_incompressible(32 * 1024, 0x55AA_33CC_11EE_7799),
    }
    .encode()
    .expect("encode incompressible chunk");
    let expected = compress_pack_base(&compressible).expect("single compress_pack_base");

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let compressible = compressible.as_slice();
            let incompressible = incompressible.as_slice();
            let expected = expected.as_slice();
            scope.spawn(move || {
                for _ in 0..8 {
                    let compressed =
                        compress_pack_base(compressible).expect("concurrent compress_pack_base");
                    assert_eq!(compressed, expected);
                    assert_eq!(
                        decompress_exact_io(&compressed, compressible.len()).expect("decompress"),
                        compressible
                    );
                    assert!(compress_pack_base(incompressible).is_none());
                }
            });
        }
    });
}
