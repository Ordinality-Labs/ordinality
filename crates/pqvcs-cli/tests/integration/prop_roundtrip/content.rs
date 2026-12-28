//! Batched xorshift64 fixture generator for `prop_roundtrip`.

/// Expands a seed into bytes (xorshift64), so the proptest value stays small
/// even when the file is megabytes long.
pub(super) fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    if x == 0 {
        x = 0x6a09_e667_f3bc_c909;
    }
    let mut out = Vec::with_capacity(len);
    let mut buf = [0u8; 4096];
    let mut remaining = len;
    while remaining > 0 {
        let chunk_len = remaining.min(buf.len());
        let (words, tail) = buf[..chunk_len].as_chunks_mut::<8>();
        for word in words {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *word = x.to_le_bytes();
        }
        if !tail.is_empty() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            tail.copy_from_slice(&x.to_le_bytes()[..tail.len()]);
        }
        out.extend_from_slice(&buf[..chunk_len]);
        remaining -= chunk_len;
    }
    out
}

#[test]
fn content_matches_reference_xorshift64_sequence() {
    fn reference(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
        if x == 0 {
            x = 0x6a09_e667_f3bc_c909;
        }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.extend_from_slice(&x.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    for seed in [0, 1, 42, 0x9e37_79b9_7f4a_7c15, u64::MAX] {
        for len in [0, 7, 8, 4096, 4103] {
            let actual = content(seed, len);
            let expected = reference(seed, len);
            assert_eq!(
                actual.len(),
                len,
                "length mismatch for seed={seed} len={len}"
            );
            assert_eq!(actual, expected, "bytes mismatch for seed={seed} len={len}");
        }
    }
}
