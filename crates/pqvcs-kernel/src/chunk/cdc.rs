//! Pure-integer FastCDC v2020 mask selection and cut iterators.
//!
//! Computes mask indices with checked integer arithmetic rather than `f64::log2`
//! so the binary does not pull in `libm.so.6` / `log2@GLIBC_2.29`.

use std::cell::RefCell;
use std::io;

use fastcdc::v2020;

use crate::error::KernelError;
use crate::object::{chunk_header, CHUNK_HEADER_LEN};

use super::ChunkerParams;

/// Initial cursor buffer capacity before stepped growth up to `target_len`.
const INITIAL_CDC_BUFFER_LEN: usize = 64 << 10;

/// Intermediate cursor buffer size (1 MiB, matching `CHUNK_THRESHOLD`) so
/// cold streams step `64 KiB -> 1 MiB -> target_len` instead of doubling eight
/// times while still capping 1 MiB streams at 1 MiB on EOF.
const MID_CDC_BUFFER_LEN: usize = 1 << 20;

/// Small stack probe used before growing `ReaderCdc::buffer` so streams that
/// end at or near the current capacity hit EOF without allocating or zeroing
/// a larger buffer.
const EOF_PROBE_LEN: usize = 4 << 10;

/// Target window payload bytes buffered before cutting a parallel window.
/// Matches `PREPARED_WINDOW_MAX_BYTES` (8 MiB) in `pipeline.rs`.
const CDC_WINDOW_TARGET_BYTES: usize = 8 << 20;

/// Hard upper bound on `ReaderCdc` target buffer size (24 MiB) so large
/// `max_size` configurations remain memory-bounded.
const MAX_CDC_BUFFER_LEN: usize = 24 << 20;

/// Maximum number of initialized window buffers retained per thread (one per
/// side of the double-buffered parallel reader pipeline).
const MAX_POOLED_CDC_BUFFERS: usize = 2;

thread_local! {
    /// Per-thread pool of initialized window buffers. Lengths are preserved
    /// (never `clear()`ed) so safe Rust reuses resident pages without
    /// zero-filling.
    static CDC_WINDOW_BUFFER_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Checks out the largest initialized window buffer from the current thread's
/// pool, if any.
fn take_pooled_window_buffer() -> Option<Vec<u8>> {
    CDC_WINDOW_BUFFER_POOL
        .try_with(|pool| {
            let mut buffers = pool.try_borrow_mut().ok()?;
            let best_idx = buffers
                .iter()
                .enumerate()
                .max_by_key(|(_, b)| b.len())
                .map(|(i, _)| i)?;
            Some(buffers.swap_remove(best_idx))
        })
        .ok()
        .flatten()
}

/// Returns an initialized window buffer to the current thread's pool without
/// calling `clear()`, rejecting empty or oversized (`> MAX_CDC_BUFFER_LEN`)
/// buffers.
fn recycle_pooled_window_buffer(buf: Vec<u8>) {
    if buf.is_empty() || buf.len() > MAX_CDC_BUFFER_LEN || buf.capacity() > MAX_CDC_BUFFER_LEN {
        return;
    }
    let _ = CDC_WINDOW_BUFFER_POOL.try_with(|pool| {
        let Ok(mut buffers) = pool.try_borrow_mut() else {
            return;
        };
        if buffers.len() < MAX_POOLED_CDC_BUFFERS {
            buffers.push(buf);
        } else if let Some(smallest) = buffers.iter_mut().min_by_key(|b| b.len())
            && buf.len() > smallest.len()
        {
            *smallest = buf;
        }
    });
}

/// Returns the target cursor buffer capacity for `max_size`: at least
/// `PREPARED_WINDOW_MAX_BYTES + max_size` (capped safely at `MAX_CDC_BUFFER_LEN`,
/// while always holding at least `max_size`) so a full parallel window can be
/// cut with at most one `compact()` shift.
fn cdc_buffer_len(max_size: usize) -> usize {
    CDC_WINDOW_TARGET_BYTES
        .saturating_add(max_size)
        .min(MAX_CDC_BUFFER_LEN)
        .max(max_size)
}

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

/// Detached, immutable window buffer swapped out of [`ReaderCdc`] so background
/// workers can hash its chunks while the chunker fills a second buffer.
pub(super) struct OwnedChunkWindow {
    pub(super) buffer: Vec<u8>,
    pub(super) ranges: Vec<(usize, usize)>,
}

/// Streaming FastCDC v2020 chunker driven directly by [`v2020::cut`].
///
/// Tracks valid unread bytes in `buffer[pos..end]` and only compacts remaining
/// bytes to index `0` when free tail space falls below `config.max_size` (or at
/// most once per window in [`Self::next_chunk_window`]).
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct ReaderCdc<R: io::Read> {
    buffer: Vec<u8>,
    target_len: usize,
    pos: usize,
    end: usize,
    source: R,
    eof: bool,
    config: CdcConfig,
    compactions: usize,
    pooled: bool,
}

impl<R: io::Read> Drop for ReaderCdc<R> {
    fn drop(&mut self) {
        if self.pooled {
            let buf = std::mem::take(&mut self.buffer);
            recycle_pooled_window_buffer(buf);
        }
    }
}

impl<R: io::Read> ReaderCdc<R> {
    #[doc(hidden)]
    pub fn new(source: R, config: CdcConfig) -> Self {
        Self::new_inner(source, config, Vec::new(), 0, false)
    }

    pub(super) fn with_pooled_prefix_and_min_buffer(
        source: R,
        config: CdcConfig,
        prefix: Vec<u8>,
        min_buffer_len: usize,
    ) -> Self {
        Self::new_inner(source, config, prefix, min_buffer_len, true)
    }

    fn new_inner(
        source: R,
        config: CdcConfig,
        mut prefix: Vec<u8>,
        min_buffer_len: usize,
        pooled: bool,
    ) -> Self {
        let end = prefix.len();
        let target_len = cdc_buffer_len(config.max_size).max(min_buffer_len).max(end);
        let initial_len = target_len.min(INITIAL_CDC_BUFFER_LEN).max(end);
        let buffer = if prefix.is_empty() {
            if pooled && let Some(mut buf) = take_pooled_window_buffer() {
                if buf.len() < initial_len {
                    buf.resize(initial_len, 0);
                }
                buf
            } else {
                vec![0_u8; initial_len]
            }
        } else {
            if prefix.len() < initial_len {
                prefix.resize(initial_len, 0);
            }
            prefix
        };
        Self {
            buffer,
            target_len,
            pos: 0,
            end,
            source,
            eof: false,
            config,
            compactions: 0,
            pooled,
        }
    }

    /// Checks out a pooled second window buffer (resizing to `self.target_len`
    /// if smaller) or allocates a single `self.target_len` buffer directly.
    pub(super) fn take_second_window_buffer(&self) -> Vec<u8> {
        let target = self.target_len;
        if self.pooled
            && let Some(mut buf) = take_pooled_window_buffer()
        {
            if buf.len() < target {
                buf.resize(target, 0);
            }
            return buf;
        }
        vec![0_u8; target]
    }

    /// Returns a finished window buffer to the thread-local pool when this
    /// chunker uses pooled buffers.
    pub(super) fn recycle_window_buffer(&self, buf: Vec<u8>) {
        if self.pooled {
            recycle_pooled_window_buffer(buf);
        }
    }

    /// Returns the number of `copy_within` buffer compactions performed so far.
    #[doc(hidden)]
    pub fn compaction_count(&self) -> usize {
        self.compactions
    }

    /// Returns the current allocated length of the internal read buffer.
    #[doc(hidden)]
    pub fn buffer_len(&self) -> usize {
        self.buffer.len()
    }

    pub(super) fn buffered_len(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }

    pub(super) fn is_at_eof(&self) -> bool {
        self.eof && self.buffered_len() == 0
    }

    pub(super) fn buffered_slice(&self) -> &[u8] {
        self.buffer.get(self.pos..self.end).unwrap_or_default()
    }

    pub(super) fn active_slice(&self) -> &[u8] {
        self.buffer.get(..self.end).unwrap_or_default()
    }

    fn grow_buffer(&mut self) -> bool {
        let current = self.buffer.len();
        if current >= self.target_len {
            return false;
        }
        let next = if current < MID_CDC_BUFFER_LEN {
            MID_CDC_BUFFER_LEN.min(self.target_len)
        } else {
            self.target_len
        };
        if next <= current {
            return false;
        }
        self.buffer.resize(next, 0);
        true
    }

    /// Probes the reader with a small stack buffer before stepping `self.buffer`
    /// from `64 KiB` to `1 MiB` and then directly to `limit.min(self.target_len)`.
    /// Stops immediately at EOF without allocating or zero-filling additional capacity.
    fn probe_and_grow(&mut self, limit: usize) -> io::Result<bool> {
        let max_grow = limit.min(self.target_len);
        let avail = max_grow.saturating_sub(self.end);
        if avail == 0 {
            return Ok(false);
        }
        let probe_len = EOF_PROBE_LEN.min(avail);
        let mut probe = [0_u8; EOF_PROBE_LEN];
        let n = loop {
            let Some(dst) = probe.get_mut(..probe_len) else {
                return Ok(false);
            };
            match self.source.read(dst) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(n) => break n.min(probe_len),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        let needed = self.end.saturating_add(n);
        let step = if self.buffer.len() < MID_CDC_BUFFER_LEN {
            MID_CDC_BUFFER_LEN
        } else {
            max_grow
        };
        let next = step.max(needed).min(max_grow);
        if next < needed {
            return Ok(false);
        }
        if next > self.buffer.len() {
            self.buffer.resize(next, 0);
        }
        if let (Some(dst), Some(src)) = (self.buffer.get_mut(self.end..needed), probe.get(..n)) {
            dst.copy_from_slice(src);
            self.end = needed;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        if self.pos >= self.end {
            self.pos = 0;
            self.end = 0;
            return;
        }
        self.buffer.copy_within(self.pos..self.end, 0);
        self.end = self.end.saturating_sub(self.pos);
        self.pos = 0;
        self.compactions = self.compactions.saturating_add(1);
    }

    pub(super) fn fill_at_least(&mut self, min_bytes: usize) -> io::Result<()> {
        let grow_limit = min_bytes.max(INITIAL_CDC_BUFFER_LEN).min(self.target_len);
        while !self.eof && self.buffered_len() < min_bytes {
            let read_end = self.buffer.len().min(grow_limit);
            if self.end >= read_end {
                if self.pos > 0 {
                    self.compact();
                    continue;
                }
                if !self.probe_and_grow(grow_limit)? {
                    break;
                }
                continue;
            }
            let Some(dst) = self.buffer.get_mut(self.end..read_end) else {
                break;
            };
            if dst.is_empty() {
                break;
            }
            match self.source.read(dst) {
                Ok(0) => self.eof = true,
                Ok(n) => self.end = self.end.saturating_add(n).min(read_end),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn fill_buffer(&mut self) -> io::Result<()> {
        if self.eof || self.buffered_len() >= self.config.max_size {
            return Ok(());
        }
        let read_limit = self.buffer.len().min(self.target_len);
        let free_tail = read_limit.saturating_sub(self.end);
        if self.pos > 0 && free_tail < self.config.max_size && self.buffer.len() >= self.target_len
        {
            self.compact();
        }
        while !self.eof {
            let read_limit = self.buffer.len().min(self.target_len);
            if self.end >= read_limit {
                if self.buffered_len() >= self.config.max_size {
                    break;
                }
                if self.pos > 0 && self.buffer.len() >= self.target_len {
                    self.compact();
                } else if !self.grow_buffer() {
                    if self.pos > 0 {
                        self.compact();
                    } else {
                        break;
                    }
                }
                continue;
            }
            let Some(dst) = self.buffer.get_mut(self.end..read_limit) else {
                break;
            };
            match self.source.read(dst) {
                Ok(0) => self.eof = true,
                Ok(n) => self.end = self.end.saturating_add(n).min(read_limit),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Fills the cursor buffer for a window, performing at most one `compact`
    /// shift when buffered bytes fall below the refill threshold and growing
    /// `self.buffer` geometrically only when filled (stopping immediately at EOF).
    fn fill_window(&mut self, fill_goal: usize) -> io::Result<()> {
        let target = fill_goal.min(self.target_len).max(self.config.max_size);
        let refill_threshold = target.div_euclid(2).max(self.config.max_size);
        if self.eof || self.buffered_len() >= refill_threshold {
            return Ok(());
        }
        if self.pos > 0 {
            self.compact();
        }
        while !self.eof && self.end < target {
            if self.end >= self.buffer.len() {
                if !self.probe_and_grow(target)? {
                    break;
                }
                continue;
            }
            let read_end = self.buffer.len().min(target);
            let Some(dst) = self.buffer.get_mut(self.end..read_end) else {
                break;
            };
            if dst.is_empty() {
                break;
            }
            match self.source.read(dst) {
                Ok(0) => self.eof = true,
                Ok(n) => self.end = self.end.saturating_add(n).min(read_end),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Fills the cursor buffer at most once (with at most one `compact` shift)
    /// and cuts up to `max_chunks` chunks (and up to `max_bytes` bytes, always
    /// at least one chunk if any bytes remain) into `ranges`, returning `true`
    /// if at least one chunk was cut.
    pub(super) fn prepare_window(
        &mut self,
        max_chunks: usize,
        max_bytes: u64,
        ranges: &mut Vec<(usize, usize)>,
    ) -> io::Result<bool> {
        ranges.clear();
        let fill_goal = usize::try_from(max_bytes)
            .unwrap_or(usize::MAX)
            .saturating_add(self.config.max_size);
        self.fill_window(fill_goal)?;
        if self.buffered_len() == 0 {
            return Ok(false);
        }

        let limit_chunks = max_chunks.max(1);
        let mut window_bytes: u64 = 0;
        while ranges.len() < limit_chunks {
            if !ranges.is_empty() && window_bytes >= max_bytes {
                break;
            }
            let remaining_len = self.buffered_len();
            if remaining_len == 0 || (!self.eof && remaining_len < self.config.max_size) {
                break;
            }
            let Some(remaining) = self.buffer.get(self.pos..self.end) else {
                break;
            };
            let count = self.config.cut(remaining);
            if count == 0 {
                break;
            }
            let count_u64 = u64::try_from(count).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "chunk longer than u64::MAX")
            })?;
            if !ranges.is_empty() && window_bytes.saturating_add(count_u64) > max_bytes {
                break;
            }
            let chunk_end = self
                .pos
                .checked_add(count)
                .filter(|&e| e <= self.end)
                .ok_or_else(|| io::Error::other("fastcdc cut exceeded buffered length"))?;
            let start = self.pos;
            self.pos = chunk_end;
            window_bytes = window_bytes.saturating_add(count_u64);
            ranges.push((start, count));
        }

        Ok(!ranges.is_empty())
    }

    /// Swaps out the current buffer as an immutable [`OwnedChunkWindow`] while
    /// copying any unread tail bytes into `recycle_buf` and installing it as
    /// the active cursor buffer for subsequent reads.
    pub(super) fn take_prepared_window(
        &mut self,
        ranges: Vec<(usize, usize)>,
        mut recycle_buf: Vec<u8>,
    ) -> OwnedChunkWindow {
        let remaining_buffered = self.buffered_len();
        if remaining_buffered > 0 {
            if recycle_buf.len() < remaining_buffered {
                let target = remaining_buffered
                    .max(INITIAL_CDC_BUFFER_LEN)
                    .min(self.target_len)
                    .max(remaining_buffered);
                recycle_buf.resize(target, 0);
            }
            if let (Some(dst), Some(src)) = (
                recycle_buf.get_mut(..remaining_buffered),
                self.buffer.get(self.pos..self.end),
            ) {
                dst.copy_from_slice(src);
            }
            self.compactions = self.compactions.saturating_add(1);
        }
        let buffer = std::mem::replace(&mut self.buffer, recycle_buf);
        self.pos = 0;
        self.end = remaining_buffered;
        OwnedChunkWindow { buffer, ranges }
    }

    /// Public hidden wrapper around [`Self::prepare_window`] for kernel
    /// integration tests that verify window cutting and compaction bounds.
    #[doc(hidden)]
    pub fn cut_window_ranges(
        &mut self,
        max_chunks: usize,
        max_bytes: u64,
        ranges: &mut Vec<(usize, usize)>,
    ) -> io::Result<Option<&[u8]>> {
        if !self.prepare_window(max_chunks, max_bytes, ranges)? {
            return Ok(None);
        }
        Ok(Some(self.active_slice()))
    }

    pub(super) fn next_chunk_slice(&mut self) -> io::Result<Option<&[u8]>> {
        self.fill_buffer()?;
        if self.buffered_len() == 0 {
            return Ok(None);
        }
        let window = self.buffer.get(self.pos..self.end).unwrap_or_default();
        let count = self.config.cut(window);
        if count == 0 {
            return Ok(None);
        }
        let chunk_end = self
            .pos
            .checked_add(count)
            .filter(|&e| e <= self.end)
            .ok_or_else(|| io::Error::other("fastcdc cut exceeded buffered length"))?;
        let start = self.pos;
        self.pos = chunk_end;
        self.buffer
            .get(start..chunk_end)
            .ok_or_else(|| io::Error::other("fastcdc cut exceeded buffered length"))
            .map(Some)
    }

    pub(super) fn next_chunk_into(&mut self, mut buf: Vec<u8>) -> io::Result<Option<Vec<u8>>> {
        let Some(chunk_slice) = self.next_chunk_slice()? else {
            return Ok(None);
        };
        let header = chunk_header(chunk_slice.len())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let needed = CHUNK_HEADER_LEN.saturating_add(chunk_slice.len());
        buf.clear();
        if buf.capacity() == 0 {
            buf.reserve_exact(needed);
        } else {
            buf.reserve(needed);
        }
        buf.extend_from_slice(&header);
        buf.extend_from_slice(chunk_slice);
        Ok(Some(buf))
    }

    pub(super) fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.next_chunk_into(Vec::new())
    }
}

impl<R: io::Read> Iterator for ReaderCdc<R> {
    type Item = io::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_chunk().transpose()
    }
}
