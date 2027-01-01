//! Exhaustive bit-exactness tests for `pqvcs_kernel::crc32c` and
//! `pqvcs_kernel::crc32c_append` against `::crc32c`.

fn deterministic_bytes(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state >> 56) as u8);
    }
    out
}

#[test]
fn bit_exact_for_all_lengths_0_to_4096() {
    let buf = deterministic_bytes(4096);
    for len in 0..=4096 {
        let slice = &buf[..len];
        let expected = ::crc32c::crc32c(slice);
        let actual = crate::crc32c(slice);
        assert_eq!(actual, expected, "crc32c mismatch at len={len}");
        assert_eq!(
            crate::crc32c_append(0, slice),
            expected,
            "crc32c_append(0, ..) mismatch at len={len}"
        );
    }
}

#[test]
fn bit_exact_for_large_buffers_64kib_and_1mib() {
    for &len in &[
        4079,
        4080,
        4081,
        4096,
        8160,
        64 * 1024 - 1,
        64 * 1024,
        64 * 1024 + 1,
        1024 * 1024 - 1,
        1024 * 1024,
        1024 * 1024 + 1,
    ] {
        let buf = deterministic_bytes(len);
        let expected = ::crc32c::crc32c(&buf);
        let actual = crate::crc32c(&buf);
        assert_eq!(actual, expected, "crc32c mismatch at len={len}");
    }
}

#[test]
fn bit_exact_for_all_alignments_0_to_16() {
    let max_len = 64 * 1024 + 16;
    let buf = deterministic_bytes(max_len);
    let test_lens = [
        0,
        1,
        7,
        8,
        15,
        16,
        63,
        64,
        543,
        544,
        545,
        1088,
        2040,
        2048,
        4079,
        4080,
        4081,
        4096,
        64 * 1024,
    ];
    for align in 0..16 {
        for &len in &test_lens {
            let slice = &buf[align..align + len];
            let expected = ::crc32c::crc32c(slice);
            let actual = crate::crc32c(slice);
            assert_eq!(
                actual, expected,
                "crc32c mismatch at align={align}, len={len}"
            );
        }
    }
}

#[test]
fn bit_exact_for_nonzero_seed_crcs() {
    let buf = deterministic_bytes(64 * 1024);
    let seeds = [0u32, 1, 0x1234_5678, 0xDEAD_BEEF, 0x8000_0000, u32::MAX];
    let lens = [0, 1, 15, 543, 544, 2040, 4080, 4096, 8192, 64 * 1024];

    for &seed in &seeds {
        for &len in &lens {
            let slice = &buf[..len];
            let expected = ::crc32c::crc32c_append(seed, slice);
            let actual = crate::crc32c_append(seed, slice);
            assert_eq!(
                actual, expected,
                "crc32c_append mismatch for seed={seed:#x}, len={len}"
            );
        }
    }
}

#[test]
fn bit_exact_across_multi_chunk_split_boundaries() {
    let buf = deterministic_bytes(16 * 1024 + 37);
    let full_expected = ::crc32c::crc32c(&buf);

    // Two-way splits at key boundaries (short, small/med/large block boundaries, misaligned).
    let split_points = [
        0,
        1,
        7,
        8,
        15,
        16,
        543,
        544,
        545,
        2039,
        2040,
        2041,
        4079,
        4080,
        4081,
        4096,
        8160,
        12240,
        buf.len() - 1,
        buf.len(),
    ];
    for &split in &split_points {
        let (left, right) = buf.split_at(split);
        let c1 = crate::crc32c(left);
        let c2 = crate::crc32c_append(c1, right);
        assert_eq!(c2, full_expected, "2-way split mismatch at split={split}");
    }

    // Multi-chunk streaming splits with varying chunk sizes.
    for &chunk_size in &[1, 7, 13, 64, 543, 544, 545, 2040, 4080, 4096, 5000] {
        let mut acc = 0u32;
        for chunk in buf.chunks(chunk_size) {
            acc = crate::crc32c_append(acc, chunk);
        }
        assert_eq!(
            acc, full_expected,
            "multi-chunk mismatch for chunk_size={chunk_size}"
        );
    }

    // Multi-chunk with non-zero initial seed.
    let seed = 0xCAFE_BABEu32;
    let seeded_expected = ::crc32c::crc32c_append(seed, &buf);
    let mut acc = seed;
    for chunk in buf.chunks(2047) {
        acc = crate::crc32c_append(acc, chunk);
    }
    assert_eq!(acc, seeded_expected);
}
