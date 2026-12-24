//! Deterministic non-cryptographic PRNG for synthetic benchmark workloads.
//!
//! Nothing cryptographic or signed is generated here; signing randomness comes
//! from `aws_lc_rs::rand::SystemRandom`. This module provides a small, fast,
//! reproducible multi-stream generator (`SplitMix64` seeding `Xoshiro256StarStar`)
//! so `pqvcs-bench` does not pull `rand_chacha` and its transitive crates into
//! the workspace dependency graph.

const GOLDEN_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const STREAM_SALT: u64 = 0xD1B5_4A32_D192_ED03;

/// A deterministic, multi-stream non-cryptographic PRNG for benchmark inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchRng {
    seed: u64,
    state: [u64; 4],
}

fn splitmix64_next(x: &mut u64) -> u64 {
    *x = x.wrapping_add(GOLDEN_GAMMA);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn init_state(seed: u64, stream: u64) -> [u64; 4] {
    let mut mixer = seed;
    let mixed_seed = splitmix64_next(&mut mixer);
    mixer = mixed_seed ^ stream.wrapping_mul(GOLDEN_GAMMA).wrapping_add(STREAM_SALT);
    let s0 = splitmix64_next(&mut mixer);
    let s1 = splitmix64_next(&mut mixer);
    let s2 = splitmix64_next(&mut mixer);
    let s3 = splitmix64_next(&mut mixer);
    // Xoshiro256StarStar has an absorbing all-zero state; guard against it.
    if (s0 | s1 | s2 | s3) == 0 {
        [GOLDEN_GAMMA, 0, 0, 0]
    } else {
        [s0, s1, s2, s3]
    }
}

impl BenchRng {
    /// Creates a new generator initialized from `seed` on stream `0`.
    #[must_use]
    pub fn seed_from_u64(seed: u64) -> Self {
        Self {
            seed,
            state: init_state(seed, 0),
        }
    }

    /// Selects an independent stream derived from the original seed and `stream`.
    pub fn set_stream(&mut self, stream: u64) {
        self.state = init_state(self.seed, stream);
    }

    /// Returns the next pseudorandom `u64` from the current stream (`xoshiro256**`).
    pub fn next_u64(&mut self) -> u64 {
        let [s0, s1, s2, s3] = self.state;
        let result = s1.wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s1 << 17;

        let s2 = s2 ^ s0;
        let s3 = s3 ^ s1;
        let s1 = s1 ^ s2;
        let s0 = s0 ^ s3;
        let s2 = s2 ^ t;
        let s3 = s3.rotate_left(45);

        self.state = [s0, s1, s2, s3];
        result
    }

    /// Fills `dest` with pseudorandom bytes in little-endian 8-byte blocks.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        let (chunks, remainder) = dest.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64().to_le_bytes();
        }
        if !remainder.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            for (dst, src) in remainder.iter_mut().zip(tail) {
                *dst = src;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_determinism() {
        let mut a = BenchRng::seed_from_u64(42);
        let mut b = BenchRng::seed_from_u64(42);
        let seq_a: Vec<u64> = (0..64).map(|_| a.next_u64()).collect();
        let seq_b: Vec<u64> = (0..64).map(|_| b.next_u64()).collect();
        assert_eq!(seq_a, seq_b);

        let mut c = BenchRng::seed_from_u64(43);
        let seq_c: Vec<u64> = (0..64).map(|_| c.next_u64()).collect();
        assert_ne!(seq_a, seq_c);
    }

    #[test]
    fn stream_separation() {
        let mut default_stream = BenchRng::seed_from_u64(7);
        let mut explicit_zero = BenchRng::seed_from_u64(7);
        explicit_zero.set_stream(0);
        assert_eq!(default_stream.next_u64(), explicit_zero.next_u64());

        let mut stream_one = BenchRng::seed_from_u64(7);
        stream_one.set_stream(1);
        let mut stream_max = BenchRng::seed_from_u64(7);
        stream_max.set_stream(u64::MAX);

        let v0 = BenchRng::seed_from_u64(7).next_u64();
        let v1 = stream_one.next_u64();
        let vmax = stream_max.next_u64();
        assert_ne!(v0, v1);
        assert_ne!(v0, vmax);
        assert_ne!(v1, vmax);

        // (seed=0, stream=1) and (seed=1, stream=0) must not collide.
        let mut a = BenchRng::seed_from_u64(0);
        a.set_stream(1);
        let mut b = BenchRng::seed_from_u64(1);
        b.set_stream(0);
        assert_ne!(a.next_u64(), b.next_u64());
    }

    #[test]
    fn fill_bytes_alignment_across_partial_tails() {
        for len in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 37] {
            let mut rng_bytes = BenchRng::seed_from_u64(99);
            let mut buf = vec![0xAAu8; len];
            rng_bytes.fill_bytes(&mut buf);

            let mut rng_words = BenchRng::seed_from_u64(99);
            let mut expected = Vec::with_capacity(len);
            while expected.len() < len {
                let word = rng_words.next_u64().to_le_bytes();
                let take = (len - expected.len()).min(8);
                expected.extend_from_slice(&word[..take]);
            }
            assert_eq!(buf, expected, "mismatch for len={len}");
        }
    }

    #[test]
    fn zero_seed_and_zero_stream_produce_non_zero_output() {
        let mut rng = BenchRng::seed_from_u64(0);
        assert_ne!(rng.state, [0, 0, 0, 0]);
        let outputs: Vec<u64> = (0..16).map(|_| rng.next_u64()).collect();
        assert!(outputs.iter().any(|&v| v != 0));
        assert_ne!(outputs[0], outputs[1]);
    }
}
