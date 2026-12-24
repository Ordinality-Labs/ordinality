//! Pure-integer FastCDC v2020 mask selection and cut iterators.
//!
//! Computes mask indices with checked integer arithmetic rather than `f64::log2`
//! so the binary does not pull in `libm.so.6` / `log2@GLIBC_2.29`.

use std::io;

use fastcdc::v2020;

use crate::error::KernelError;

use super::ChunkerParams;

/// Computes `(value as f64).log2().round() as u32` with pure integer arithmetic
/// for any valid FastCDC average size in `v2020::AVERAGE_MIN..=v2020::AVERAGE_MAX`.
///
/// For `k = floor(log2(value))`, `log2(value) >= k + 0.5` iff
/// `value >= 2^(k + 0.5)` iff `value^2 >= 2^(2k + 1)`. Because `value <= 2^22`,
/// both `value^2` and `1u64 << (2k + 1)` fit within `u64`, and because
/// `sqrt(2)` is irrational there are no half-way ties.
#[doc(hidden)]
pub fn rounded_log2(value: usize) -> Result<u32, KernelError> {
    let v = u64::try_from(value)
        .map_err(|_| KernelError::InvalidParams("chunker avg outside u64 range"))?;
    let k = v
        .checked_ilog2()
        .ok_or(KernelError::InvalidParams("chunker avg must be positive"))?;
    let v_sq = v
        .checked_mul(v)
        .ok_or(KernelError::InvalidParams("chunker avg square overflow"))?;
    let shift = k
        .checked_mul(2)
        .and_then(|two_k| two_k.checked_add(1))
        .ok_or(KernelError::InvalidParams(
            "chunker avg log2 shift overflow",
        ))?;
    let half_pow_sq = 1_u64
        .checked_shl(shift)
        .ok_or(KernelError::InvalidParams("chunker avg threshold overflow"))?;
    if v_sq >= half_pow_sq {
        k.checked_add(1)
            .ok_or(KernelError::InvalidParams("chunker avg log2 overflow"))
    } else {
        Ok(k)
    }
}

/// Selects the strict (`mask_s`) and relaxed (`mask_l`) masks from
/// [`v2020::MASKS`] without calling `f64::log2` (avoiding `libm.so.6`).
#[doc(hidden)]
pub fn select_masks(avg_size: usize, normalization: u8) -> Result<(u64, u64), KernelError> {
    if normalization > 3 {
        return Err(KernelError::InvalidParams(
            "chunker normalization level must be 0 to 3",
        ));
    }
    let bits = rounded_log2(avg_size)?;
    let norm = u32::from(normalization);
    let strict_idx = bits
        .checked_add(norm)
        .and_then(|i| usize::try_from(i).ok())
        .ok_or(KernelError::InvalidParams(
            "chunker strict mask index overflow",
        ))?;
    let loose_idx = bits
        .checked_sub(norm)
        .and_then(|i| usize::try_from(i).ok())
        .ok_or(KernelError::InvalidParams(
            "chunker loose mask index underflow",
        ))?;
    let mask_s = *v2020::MASKS
        .get(strict_idx)
        .ok_or(KernelError::InvalidParams(
            "chunker strict mask out of range",
        ))?;
    let mask_l = *v2020::MASKS
        .get(loose_idx)
        .ok_or(KernelError::InvalidParams(
            "chunker loose mask out of range",
        ))?;
    Ok((mask_s, mask_l))
}

/// Precomputed integer FastCDC v2020 cut configuration.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct CdcConfig {
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    mask_s: u64,
    mask_l: u64,
    mask_s_ls: u64,
    mask_l_ls: u64,
}

impl CdcConfig {
    #[doc(hidden)]
    pub fn from_params(params: &ChunkerParams) -> Result<Self, KernelError> {
        let size =
            |v: u32| usize::try_from(v).map_err(|_| KernelError::InvalidParams("chunker size"));
        let min_size = size(params.min)?;
        let avg_size = size(params.avg)?;
        let max_size = size(params.max)?;
        let (mask_s, mask_l) = select_masks(avg_size, params.normalization)?;
        Ok(Self {
            min_size,
            avg_size,
            max_size,
            mask_s,
            mask_l,
            mask_s_ls: mask_s.wrapping_shl(1),
            mask_l_ls: mask_l.wrapping_shl(1),
        })
    }

    fn cut(&self, source: &[u8]) -> usize {
        let (_hash, length) = v2020::cut(
            source,
            self.min_size,
            self.avg_size,
            self.max_size,
            self.mask_s,
            self.mask_l,
            self.mask_s_ls,
            self.mask_l_ls,
        );
        length
    }
}

/// In-memory FastCDC v2020 iterator driven directly by [`v2020::cut`].
pub(super) struct SliceCdc<'a> {
    source: &'a [u8],
    processed: usize,
    config: CdcConfig,
}

impl<'a> SliceCdc<'a> {
    #[doc(hidden)]
    pub fn new(source: &'a [u8], config: CdcConfig) -> Self {
        Self {
            source,
            processed: 0,
            config,
        }
    }
}

impl Iterator for SliceCdc<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        let remaining = self.source.get(self.processed..)?;
        if remaining.is_empty() {
            return None;
        }
        let length = self.config.cut(remaining);
        if length == 0 {
            return None;
        }
        let offset = self.processed;
        self.processed = self.processed.saturating_add(length);
        Some((offset, length))
    }
}

/// Streaming FastCDC v2020 chunker driven directly by [`v2020::cut`].
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct ReaderCdc<R: io::Read> {
    buffer: Vec<u8>,
    length: usize,
    source: R,
    eof: bool,
    config: CdcConfig,
}

impl<R: io::Read> ReaderCdc<R> {
    #[doc(hidden)]
    pub fn new(source: R, config: CdcConfig) -> Self {
        Self {
            buffer: vec![0_u8; config.max_size],
            length: 0,
            source,
            eof: false,
            config,
        }
    }

    fn fill_buffer(&mut self) -> io::Result<()> {
        while !self.eof && self.length < self.buffer.len() {
            let Some(dst) = self.buffer.get_mut(self.length..) else {
                break;
            };
            match self.source.read(dst) {
                Ok(0) => self.eof = true,
                Ok(n) => self.length = self.length.saturating_add(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub(super) fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.fill_buffer()?;
        if self.length == 0 {
            return Ok(None);
        }
        let window = self.buffer.get(..self.length).unwrap_or_default();
        let count = self.config.cut(window);
        if count == 0 {
            return Ok(None);
        }
        let chunk_slice = self
            .buffer
            .get(..count)
            .ok_or_else(|| io::Error::other("fastcdc cut exceeded buffered length"))?;
        let mut data = Vec::with_capacity(count);
        data.extend_from_slice(chunk_slice);
        self.buffer.copy_within(count..self.length, 0);
        self.length = self.length.saturating_sub(count);
        Ok(Some(data))
    }
}

impl<R: io::Read> Iterator for ReaderCdc<R> {
    type Item = io::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_chunk().transpose()
    }
}
