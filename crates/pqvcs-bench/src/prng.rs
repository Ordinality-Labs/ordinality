//! Deterministic non-cryptographic PRNG for synthetic benchmark workloads.
//!
//! Uses SplitMix64 seeding and xoshiro256++ state transitions. Nothing here is
//! cryptographic; signing randomness comes from AWS-LC.

/// Fallback non-zero xoshiro256++ state used if SplitMix64 ever produces all
/// zeros.
const NON_ZERO_FALLBACK: [u64; 4] = [
    0x9E37_79B9_7F4A_7C15,
    0xBF58_476D_1CE4_E5B9,
    0x94D0_49BB_1331_11EB,
    0xD1B5_4A32_D192_ED03,
];

/// A deterministic SplitMix64-seeded xoshiro256++ PRNG for synthetic benchmark
/// fixtures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchRng {
    seed: u64,
    state: [u64; 4],
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ z.wrapping_shr(30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ z.wrapping_shr(27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ z.wrapping_shr(31)
}

fn init_state(seed: u64, stream: u64) -> [u64; 4] {
    let mut sm = seed ^ stream.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let state = [
        splitmix64(&mut sm),
        splitmix64(&mut sm),
        splitmix64(&mut sm),
        splitmix64(&mut sm),
    ];
    if state == [0, 0, 0, 0] {
        NON_ZERO_FALLBACK
    } else {
        state
    }
}

impl BenchRng {
    /// Seeds a new generator from `seed` on stream `0`.
    #[must_use]
    pub fn seed_from_u64(seed: u64) -> Self {
        Self {
            seed,
            state: init_state(seed, 0),
        }
    }

    /// Selects an independent deterministic stream for the original seed.
    pub fn set_stream(&mut self, stream: u64) {
        self.state = init_state(self.seed, stream);
    }

    /// Generates the next 64-bit pseudorandom word using xoshiro256++.
    pub fn next_u64(&mut self) -> u64 {
        let [s0, s1, s2, s3] = self.state;
        let result = s0.wrapping_add(s3).rotate_left(23).wrapping_add(s0);

        let t = s1.wrapping_shl(17);

        let s2 = s2 ^ s0;
        let s3 = s3 ^ s1;
        let s1 = s1 ^ s2;
        let s0 = s0 ^ s3;

        let s2 = s2 ^ t;
        let s3 = s3.rotate_left(45);

        self.state = [s0, s1, s2, s3];
        result
    }

    /// Fills `dest` with little-endian pseudorandom bytes.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        let (chunks, remainder) = dest.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64().to_le_bytes();
        }
        if !remainder.is_empty() {
            for (dst, src) in remainder.iter_mut().zip(self.next_u64().to_le_bytes()) {
                *dst = src;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_and_stream_are_deterministic() {
        let mut a = BenchRng::seed_from_u64(42);
        let mut b = BenchRng::seed_from_u64(42);
        for _ in 0..32 {
            assert_eq!(a.next_u64(), b.next_u64());
        }

        a.set_stream(7);
        b.set_stream(7);
        for _ in 0..32 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }

    #[test]
    fn default_stream_matches_stream_zero() {
        let mut a = BenchRng::seed_from_u64(12345);
        let mut b = BenchRng::seed_from_u64(12345);
        b.set_stream(0);
        for _ in 0..16 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }

    #[test]
    fn different_seeds_and_streams_produce_distinct_outputs() {
        let mut seed_a = BenchRng::seed_from_u64(1);
        let mut seed_b = BenchRng::seed_from_u64(2);
        let seq_a: Vec<u64> = (0..8).map(|_| seed_a.next_u64()).collect();
        let seq_b: Vec<u64> = (0..8).map(|_| seed_b.next_u64()).collect();
        assert_ne!(seq_a, seq_b);

        let mut stream_0 = BenchRng::seed_from_u64(99);
        let mut stream_1 = BenchRng::seed_from_u64(99);
        stream_1.set_stream(1);
        let mut stream_max = BenchRng::seed_from_u64(99);
        stream_max.set_stream(u64::MAX);

        let s0: Vec<u64> = (0..8).map(|_| stream_0.next_u64()).collect();
        let s1: Vec<u64> = (0..8).map(|_| stream_1.next_u64()).collect();
        let sm: Vec<u64> = (0..8).map(|_| stream_max.next_u64()).collect();
        assert_ne!(s0, s1);
        assert_ne!(s0, sm);
        assert_ne!(s1, sm);
    }

    #[test]
    fn fill_bytes_handles_empty_and_non_multiple_of_eight_lengths() {
        for len in [0usize, 1, 3, 7, 8, 9, 15, 16, 17, 31, 48] {
            let mut rng_bytes = BenchRng::seed_from_u64(777);
            let mut buf = vec![0u8; len];
            rng_bytes.fill_bytes(&mut buf);

            let mut rng_words = BenchRng::seed_from_u64(777);
            let mut expected = Vec::with_capacity(len);
            while expected.len() < len {
                expected.extend_from_slice(&rng_words.next_u64().to_le_bytes());
            }
            expected.truncate(len);

            assert_eq!(buf, expected, "length {len}");
            assert_eq!(rng_bytes.next_u64(), rng_words.next_u64(), "length {len}");
        }
    }
}
