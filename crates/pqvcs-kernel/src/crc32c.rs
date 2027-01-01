//! Hardware-accelerated Castagnoli CRC-32C (`x86_64` SSE4.2 + PCLMULQDQ fusion).
//!
//! On `x86_64` CPUs that advertise both `sse4.2` and `pclmulqdq` at runtime,
//! buffers at or above [`MIN_FUSED_LEN`] are processed by a fused kernel that
//! interleaves 4-way 128-bit `pclmulqdq` folding (Port 5) with 3-way
//! `_mm_crc32_u64` lanes (Port 1), then folds and recombines all four streams
//! with compile-time GF(2) shift constants. Short buffers, non-`x86_64` targets,
//! and `x86_64` CPUs without both features fall back to
//! `::crc32c::crc32c_append`.
//!
//! # Safety
//!
//! This module contains an isolated `unsafe` boundary for `x86_64` SIMD
//! intrinsics (`sse4.2` and `pclmulqdq`). Soundness relies on:
//! - Runtime feature detection (`is_x86_feature_detected!("sse4.2")` and
//!   `is_x86_feature_detected!("pclmulqdq")`) before calling any
//!   `#[target_feature(enable = "sse4.2,pclmulqdq")]` function.
//! - Strict bounds invariants: every pointer dereference is preceded by a
//!   remaining-length check guaranteeing all accessed offsets lie strictly
//!   within `data`.
//! - Unaligned loads (`_mm_loadu_si128` and `core::ptr::read_unaligned`) so
//!   arbitrary slice alignments are valid without UB.

#![allow(unsafe_code)]

/// Appends `data` to an existing Castagnoli CRC-32C checksum `crc`.
#[inline]
pub(crate) fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if data.len() >= x86_64_fusion::MIN_FUSED_LEN
            && std::arch::is_x86_feature_detected!("sse4.2")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
        {
            // SAFETY: Both `sse4.2` and `pclmulqdq` were verified at runtime above.
            return unsafe { x86_64_fusion::crc32c_append_fused(crc, data) };
        }
    }

    ::crc32c::crc32c_append(crc, data)
}

#[cfg(target_arch = "x86_64")]
mod x86_64_fusion {
    use core::arch::x86_64::{
        __m128i, _mm_clmulepi64_si128, _mm_crc32_u64, _mm_crc32_u8, _mm_cvtsi128_si64,
        _mm_cvtsi32_si128, _mm_extract_epi64, _mm_loadu_si128, _mm_set_epi64x, _mm_xor_si128,
    };

    /// Reflected Castagnoli CRC-32C generator polynomial (`x^32` implicit).
    const POLY_REV: u32 = 0x82F6_3B78;

    /// Bytes processed by the 4-way `pclmulqdq` stream per inner iteration (4 x 16 B).
    const PCL_STEP: usize = 64;
    /// Bytes processed per `_mm_crc32_u64` lane per inner iteration (3 x 8 B).
    const CRC_LANE_STEP: usize = 24;
    /// Total bytes processed per fused inner iteration (`64 + 3 * 24 = 136` B).
    const ITER_BYTES: usize = PCL_STEP + 3 * CRC_LANE_STEP;

    /// Extra-large L1-friendly block: 120 iterations = 16320 bytes (~16 KiB),
    /// amortizing lane recombination on 64 KiB+ buffers while keeping all four
    /// streams within 4 pages for sequential DRAM prefetching.
    const XL_ITERS: usize = 120;
    const XL_BLOCK_BYTES: usize = XL_ITERS * ITER_BYTES;

    /// Large cache-friendly block: 30 iterations = 4080 bytes (fits in L1d and
    /// covers 4080 of 4096 bytes in a single block with a 16-byte tail).
    const LARGE_ITERS: usize = 30;
    const LARGE_BLOCK_BYTES: usize = LARGE_ITERS * ITER_BYTES;

    /// Medium block: 15 iterations = 2040 bytes (targets ~2 KiB framed-log entries).
    const MED_ITERS: usize = 15;
    const MED_BLOCK_BYTES: usize = MED_ITERS * ITER_BYTES;

    /// Small block: 4 iterations = 544 bytes.
    const SMALL_ITERS: usize = 4;
    const SMALL_BLOCK_BYTES: usize = SMALL_ITERS * ITER_BYTES;

    /// Minimum buffer length to enter the fused kernel.
    pub(super) const MIN_FUSED_LEN: usize = SMALL_BLOCK_BYTES;

    /// Multiplies a reflected GF(2) polynomial by `x` modulo `P(x)`.
    const fn mul_x(a: u32) -> u32 {
        if (a & 1) != 0 {
            (a >> 1) ^ POLY_REV
        } else {
            a >> 1
        }
    }

    /// Multiplies two reflected GF(2) polynomials modulo `P(x)`.
    const fn gf2_mul(a: u32, b: u32) -> u32 {
        let mut res = 0u32;
        let mut cur = b;
        let mut i = 32u32;
        while i > 0 {
            i = i.wrapping_sub(1);
            if ((a >> i) & 1) != 0 {
                res ^= cur;
            }
            cur = mul_x(cur);
        }
        res
    }

    /// Computes `x^exp mod P(x)` in reflected representation.
    const fn x_pow_mod(mut exp: u64) -> u32 {
        let mut res = 0x8000_0000u32;
        let mut base = 0x4000_0000u32;
        while exp > 0 {
            if (exp & 1) != 0 {
                res = gf2_mul(res, base);
            }
            base = gf2_mul(base, base);
            exp >>= 1;
        }
        res
    }

    /// Returns `(K_lo, K_hi)` for folding a 128-bit XMM vector forward by `bytes`.
    ///
    /// For a 128-bit block `[S_lo, S_hi]` folded into a target block `bytes` later:
    /// - `K_lo = x^(8 * bytes + 31) mod P(x)`
    /// - `K_hi = x^(8 * bytes - 33) mod P(x)`
    const fn fold_consts(bytes: usize) -> (i64, i64) {
        let bits = (bytes as u64).wrapping_mul(8);
        let k_lo = x_pow_mod(bits.wrapping_add(31)) as i64;
        let k_hi = x_pow_mod(bits.wrapping_sub(33)) as i64;
        (k_lo, k_hi)
    }

    /// Returns the `pclmulqdq` constant for shifting a 32-bit CRC forward by `bytes`
    /// followed by `_mm_crc32_u64(0, product)`.
    const fn shift_const(bytes: usize) -> i64 {
        let bits = (bytes as u64).wrapping_mul(8);
        x_pow_mod(bits.wrapping_sub(33)) as i64
    }

    const FOLD_64: (i64, i64) = fold_consts(64);
    const FOLD_32: (i64, i64) = fold_consts(32);
    const FOLD_16: (i64, i64) = fold_consts(16);

    #[inline(always)]
    unsafe fn load_u64(ptr: *const u8) -> u64 {
        // SAFETY: Caller guarantees `ptr..ptr.add(8)` is within the slice.
        unsafe { core::ptr::read_unaligned(ptr.cast::<u64>()) }
    }

    #[inline(always)]
    unsafe fn load_m128i(ptr: *const u8) -> __m128i {
        // SAFETY: Caller guarantees `ptr..ptr.add(16)` is within the slice.
        unsafe { _mm_loadu_si128(ptr.cast::<__m128i>()) }
    }

    #[inline]
    #[target_feature(enable = "sse4.2,pclmulqdq")]
    fn fold_vec(v: __m128i, k: __m128i, next: __m128i) -> __m128i {
        let t_lo = _mm_clmulepi64_si128::<0x00>(v, k);
        let t_hi = _mm_clmulepi64_si128::<0x11>(v, k);
        _mm_xor_si128(_mm_xor_si128(t_lo, next), t_hi)
    }

    #[inline]
    #[target_feature(enable = "sse4.2,pclmulqdq")]
    fn clmul_u32_to_u64(crc: u32, k: i64) -> u64 {
        let a = _mm_cvtsi32_si128(crc as i32);
        let b = _mm_set_epi64x(0, k);
        let prod = _mm_clmulepi64_si128::<0x00>(a, b);
        _mm_cvtsi128_si64(prod) as u64
    }

    /// Processes a single contiguous block of `ITERS * 136` bytes starting at `ptr`,
    /// folding `state` (inverted CRC) into the start of the block and returning the
    /// updated inverted CRC.
    ///
    /// # Safety
    /// Caller must guarantee `ptr..ptr.add(ITERS * 136)` is valid for reads and
    /// `ITERS >= 1`.
    #[inline]
    #[target_feature(enable = "sse4.2,pclmulqdq")]
    unsafe fn process_fused_block<const ITERS: usize>(state: u32, ptr: *const u8) -> u32 {
        let pcl_bytes = const { ITERS * PCL_STEP };
        let lane_bytes = const { ITERS * CRC_LANE_STEP };
        let k_shift_3 = const { shift_const(3 * (ITERS * CRC_LANE_STEP)) };
        let k_shift_2 = const { shift_const(2 * (ITERS * CRC_LANE_STEP)) };
        let k_shift_1 = const { shift_const(ITERS * CRC_LANE_STEP) };

        let k64 = _mm_set_epi64x(FOLD_64.1, FOLD_64.0);

        // SAFETY: `ITERS >= 1`, so `pcl_bytes >= 64` and all initial 64 bytes are in bounds.
        let mut x0 = unsafe { load_m128i(ptr) };
        let mut x1 = unsafe { load_m128i(ptr.add(16)) };
        let mut x2 = unsafe { load_m128i(ptr.add(32)) };
        let mut x3 = unsafe { load_m128i(ptr.add(48)) };

        // Inject incoming CRC state into the first 32 bits of stream A.
        x0 = _mm_xor_si128(x0, _mm_cvtsi32_si128(state as i32));

        let mut p_pcl = unsafe { ptr.add(64) };
        let mut p0 = unsafe { ptr.add(pcl_bytes) };
        let mut p1 = unsafe { p0.add(lane_bytes) };
        let mut p2 = unsafe { p1.add(lane_bytes) };

        let mut crc0: u64 = 0;
        let mut crc1: u64 = 0;
        let mut crc2: u64 = 0;

        // Main interleaved loop: `ITERS - 1` folds on stream A paired with `ITERS - 1`
        // iterations of 3-way `_mm_crc32_u64` (3 x 8 bytes per lane).
        let mut i = 1usize;
        while i < ITERS {
            // SAFETY: For `i < ITERS`, `p_pcl` reads 64 bytes within `ptr..ptr+pcl_bytes`,
            // and `p0`, `p1`, `p2` each read 24 bytes within their respective `lane_bytes` spans.
            unsafe {
                let n0 = load_m128i(p_pcl);
                crc0 = _mm_crc32_u64(crc0, load_u64(p0));
                crc1 = _mm_crc32_u64(crc1, load_u64(p1));
                crc2 = _mm_crc32_u64(crc2, load_u64(p2));
                x0 = fold_vec(x0, k64, n0);

                let n1 = load_m128i(p_pcl.add(16));
                crc0 = _mm_crc32_u64(crc0, load_u64(p0.add(8)));
                crc1 = _mm_crc32_u64(crc1, load_u64(p1.add(8)));
                crc2 = _mm_crc32_u64(crc2, load_u64(p2.add(8)));
                x1 = fold_vec(x1, k64, n1);

                let n2 = load_m128i(p_pcl.add(32));
                crc0 = _mm_crc32_u64(crc0, load_u64(p0.add(16)));
                crc1 = _mm_crc32_u64(crc1, load_u64(p1.add(16)));
                crc2 = _mm_crc32_u64(crc2, load_u64(p2.add(16)));
                x2 = fold_vec(x2, k64, n2);

                let n3 = load_m128i(p_pcl.add(48));
                x3 = fold_vec(x3, k64, n3);

                p_pcl = p_pcl.add(PCL_STEP);
                p0 = p0.add(CRC_LANE_STEP);
                p1 = p1.add(CRC_LANE_STEP);
                p2 = p2.add(CRC_LANE_STEP);
            }
            i = i.wrapping_add(1);
        }

        // Final 24 bytes per CRC32 lane, overlapped with folding x0..x3 down to 128 bits.
        let k32 = _mm_set_epi64x(FOLD_32.1, FOLD_32.0);
        let k16 = _mm_set_epi64x(FOLD_16.1, FOLD_16.0);
        unsafe {
            crc0 = _mm_crc32_u64(crc0, load_u64(p0));
            crc1 = _mm_crc32_u64(crc1, load_u64(p1));
            crc2 = _mm_crc32_u64(crc2, load_u64(p2));
            x2 = fold_vec(x0, k32, x2);

            crc0 = _mm_crc32_u64(crc0, load_u64(p0.add(8)));
            crc1 = _mm_crc32_u64(crc1, load_u64(p1.add(8)));
            crc2 = _mm_crc32_u64(crc2, load_u64(p2.add(8)));
            x3 = fold_vec(x1, k32, x3);

            crc0 = _mm_crc32_u64(crc0, load_u64(p0.add(16)));
            crc1 = _mm_crc32_u64(crc1, load_u64(p1.add(16)));
            crc2 = _mm_crc32_u64(crc2, load_u64(p2.add(16)));
            x3 = fold_vec(x2, k16, x3);
        }

        // Reduce final 128-bit vector `x3` to a 32-bit CRC via two `_mm_crc32_u64` ops.
        let lo = _mm_cvtsi128_si64(x3) as u64;
        let hi = _mm_extract_epi64::<1>(x3) as u64;
        let crc_pcl = _mm_crc32_u64(_mm_crc32_u64(0, lo), hi) as u32;

        // Recombine all four stream CRCs using `pclmulqdq` shifts + a single `_mm_crc32_u64`.
        let p_pcl_shift = clmul_u32_to_u64(crc_pcl, k_shift_3);
        let p0_shift = clmul_u32_to_u64(crc0 as u32, k_shift_2);
        let p1_shift = clmul_u32_to_u64(crc1 as u32, k_shift_1);
        (_mm_crc32_u64(0, p_pcl_shift ^ p0_shift ^ p1_shift) as u32) ^ (crc2 as u32)
    }

    #[target_feature(enable = "sse4.2,pclmulqdq")]
    pub(super) unsafe fn crc32c_append_fused(crc: u32, data: &[u8]) -> u32 {
        let mut state = !crc;
        let mut ptr = data.as_ptr();
        let mut rem = data.len();

        while rem >= XL_BLOCK_BYTES {
            // SAFETY: `rem >= XL_BLOCK_BYTES` guarantees all reads are within `data`.
            state = unsafe { process_fused_block::<XL_ITERS>(state, ptr) };
            ptr = unsafe { ptr.add(XL_BLOCK_BYTES) };
            rem = rem.wrapping_sub(XL_BLOCK_BYTES);
        }

        while rem >= LARGE_BLOCK_BYTES {
            // SAFETY: `rem >= LARGE_BLOCK_BYTES` guarantees all reads are within `data`.
            state = unsafe { process_fused_block::<LARGE_ITERS>(state, ptr) };
            ptr = unsafe { ptr.add(LARGE_BLOCK_BYTES) };
            rem = rem.wrapping_sub(LARGE_BLOCK_BYTES);
        }

        while rem >= MED_BLOCK_BYTES {
            // SAFETY: `rem >= MED_BLOCK_BYTES` guarantees all reads are within `data`.
            state = unsafe { process_fused_block::<MED_ITERS>(state, ptr) };
            ptr = unsafe { ptr.add(MED_BLOCK_BYTES) };
            rem = rem.wrapping_sub(MED_BLOCK_BYTES);
        }

        while rem >= SMALL_BLOCK_BYTES {
            // SAFETY: `rem >= SMALL_BLOCK_BYTES` guarantees all reads are within `data`.
            state = unsafe { process_fused_block::<SMALL_ITERS>(state, ptr) };
            ptr = unsafe { ptr.add(SMALL_BLOCK_BYTES) };
            rem = rem.wrapping_sub(SMALL_BLOCK_BYTES);
        }

        // Handle remaining tail bytes with hardware `_mm_crc32_u64` and `_mm_crc32_u8`.
        let mut tail = u64::from(state);
        while rem >= 8 {
            // SAFETY: `rem >= 8` guarantees 8 bytes are readable at `ptr`.
            tail = _mm_crc32_u64(tail, unsafe { load_u64(ptr) });
            ptr = unsafe { ptr.add(8) };
            rem = rem.wrapping_sub(8);
        }

        let mut tail32 = tail as u32;
        while rem > 0 {
            // SAFETY: `rem > 0` guarantees 1 byte is readable at `ptr`.
            tail32 = _mm_crc32_u8(tail32, unsafe { *ptr });
            ptr = unsafe { ptr.add(1) };
            rem = rem.wrapping_sub(1);
        }

        !tail32
    }
}

#[cfg(test)]
#[path = "crc32c_tests.rs"]
mod tests;
