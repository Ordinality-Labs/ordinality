//! Streaming deterministic RFC 1951 DEFLATE encoder.
//!
//! Uses a fixed 32 KiB block buffer, a 3-byte LZ77 hash table, and RFC 1951
//! fixed Huffman codes (`BTYPE = 01`), falling back to uncompressed stored
//! blocks (`BTYPE = 00`) whenever a block does not compress. Output is 100%
//! deterministic across platforms and requires zero external dependencies.

use std::io::{self, Write};

const BLOCK_CAP: usize = 32 * 1024;
const HASH_BITS: usize = 12;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const MAX_DIST: usize = 32 * 1024;
const NO_POS: u16 = u16::MAX;

/// Length base values for DEFLATE symbols 257..=285.
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

/// Extra bits for DEFLATE length symbols 257..=285.
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// Distance base values for DEFLATE distance codes 0..=29.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

/// Extra bits for DEFLATE distance codes 0..=29.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// LSB-first bitstream writer feeding into an underlying `Write` sink.
#[derive(Debug)]
struct BitWriter<W> {
    inner: W,
    bit_buf: u64,
    bit_count: u8,
    bytes_out: u64,
}

impl<W: Write> BitWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            bit_buf: 0,
            bit_count: 0,
            bytes_out: 0,
        }
    }

    fn write_bits(&mut self, bits: u32, count: u8) -> io::Result<()> {
        self.bit_buf |= u64::from(bits) << self.bit_count;
        self.bit_count = self.bit_count.saturating_add(count);
        while self.bit_count >= 8 {
            let byte = (self.bit_buf & 0xFF) as u8;
            self.inner.write_all(&[byte])?;
            self.bytes_out = self.bytes_out.saturating_add(1);
            self.bit_buf >>= 8;
            self.bit_count = self.bit_count.saturating_sub(8);
        }
        Ok(())
    }

    fn align_to_byte(&mut self) -> io::Result<()> {
        if self.bit_count > 0 {
            let byte = (self.bit_buf & 0xFF) as u8;
            self.inner.write_all(&[byte])?;
            self.bytes_out = self.bytes_out.saturating_add(1);
            self.bit_buf = 0;
            self.bit_count = 0;
        }
        Ok(())
    }

    fn write_raw_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.align_to_byte()?;
        self.inner.write_all(bytes)?;
        self.bytes_out = self
            .bytes_out
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn finish(mut self) -> io::Result<(W, u64)> {
        self.align_to_byte()?;
        Ok((self.inner, self.bytes_out))
    }
}

/// Reverses the lowest `bits` bits of `val` (for RFC 1951 Huffman codes).
const fn reverse_bits(mut val: u32, bits: u8) -> u32 {
    let mut out = 0u32;
    let mut i = 0u8;
    while i < bits {
        out = (out << 1) | (val & 1);
        val >>= 1;
        i = i.wrapping_add(1);
    }
    out
}

/// Writes a fixed-Huffman literal/length symbol (`0..=287`).
fn write_fixed_litlen<W: Write>(bw: &mut BitWriter<W>, sym: u16) -> io::Result<()> {
    let (code, bits) = if sym <= 143 {
        (u32::from(sym).wrapping_add(0b0011_0000), 8u8)
    } else if sym <= 255 {
        (
            u32::from(sym.wrapping_sub(144)).wrapping_add(0b1_1001_0000),
            9u8,
        )
    } else if sym <= 279 {
        (u32::from(sym.wrapping_sub(256)), 7u8)
    } else {
        (
            u32::from(sym.wrapping_sub(280)).wrapping_add(0b1100_0000),
            8u8,
        )
    };
    bw.write_bits(reverse_bits(code, bits), bits)
}

/// Writes a fixed-Huffman distance code (`0..=29`) and its extra bits.
fn write_fixed_dist<W: Write>(bw: &mut BitWriter<W>, dist: usize) -> io::Result<()> {
    let dist_u16 = u16::try_from(dist).unwrap_or(u16::MAX);
    let mut code_idx = 0usize;
    for (idx, &base) in DIST_BASE.iter().enumerate() {
        if dist_u16 >= base {
            code_idx = idx;
        } else {
            break;
        }
    }
    let code = u32::try_from(code_idx).unwrap_or(0);
    bw.write_bits(reverse_bits(code, 5), 5)?;
    let extra_bits = DIST_EXTRA.get(code_idx).copied().unwrap_or(0);
    if extra_bits > 0 {
        let base = DIST_BASE.get(code_idx).copied().unwrap_or(1);
        let extra_val = u32::from(dist_u16.saturating_sub(base));
        bw.write_bits(extra_val, extra_bits)?;
    }
    Ok(())
}

/// Writes a length symbol (`3..=258`) and its extra bits.
fn write_fixed_length<W: Write>(bw: &mut BitWriter<W>, length: usize) -> io::Result<()> {
    let len_u16 = u16::try_from(length).unwrap_or(MAX_MATCH as u16);
    let mut code_idx = 0usize;
    for (idx, &base) in LEN_BASE.iter().enumerate() {
        if len_u16 >= base {
            code_idx = idx;
        } else {
            break;
        }
    }
    let sym = 257u16.wrapping_add(u16::try_from(code_idx).unwrap_or(0));
    write_fixed_litlen(bw, sym)?;
    let extra_bits = LEN_EXTRA.get(code_idx).copied().unwrap_or(0);
    if extra_bits > 0 {
        let base = LEN_BASE.get(code_idx).copied().unwrap_or(3);
        let extra_val = u32::from(len_u16.saturating_sub(base));
        bw.write_bits(extra_val, extra_bits)?;
    }
    Ok(())
}

fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
    let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
    let mixed = v.wrapping_mul(0x1E35_A7BD) >> (32usize.saturating_sub(HASH_BITS));
    usize::try_from(mixed).unwrap_or(0) & HASH_MASK
}

/// Encodes `block` into a temporary bit buffer using fixed Huffman + LZ77.
fn encode_fixed_block_tokens(block: &[u8]) -> io::Result<Vec<u8>> {
    let mut scratch = Vec::with_capacity(block.len());
    let mut bw = BitWriter::new(&mut scratch);
    let mut head = vec![NO_POS; HASH_SIZE];
    let mut pos = 0usize;
    let len = block.len();

    while pos < len {
        let mut matched_len = 0usize;
        let mut matched_dist = 0usize;

        if pos.saturating_add(MIN_MATCH) <= len {
            let b0 = block.get(pos).copied().unwrap_or(0);
            let b1 = block.get(pos.saturating_add(1)).copied().unwrap_or(0);
            let b2 = block.get(pos.saturating_add(2)).copied().unwrap_or(0);
            let h = hash3(b0, b1, b2);
            let prev = head.get(h).copied().unwrap_or(NO_POS);
            if let Some(slot) = head.get_mut(h) {
                *slot = u16::try_from(pos).unwrap_or(NO_POS);
            }
            if prev != NO_POS {
                let prev_pos = usize::from(prev);
                let dist = pos.saturating_sub(prev_pos);
                if dist > 0 && dist <= MAX_DIST {
                    let max_len = MAX_MATCH.min(len.saturating_sub(pos));
                    let mut mlen = 0usize;
                    while mlen < max_len {
                        let lhs = block.get(prev_pos.saturating_add(mlen));
                        let rhs = block.get(pos.saturating_add(mlen));
                        if lhs == rhs {
                            mlen = mlen.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    if mlen >= MIN_MATCH {
                        matched_len = mlen;
                        matched_dist = dist;
                    }
                }
            }
        }

        if matched_len >= MIN_MATCH {
            write_fixed_length(&mut bw, matched_len)?;
            write_fixed_dist(&mut bw, matched_dist)?;
            // Insert intermediate positions into hash table for better ratios.
            let end_pos = pos.saturating_add(matched_len);
            let mut next = pos.saturating_add(1);
            while next < end_pos && next.saturating_add(MIN_MATCH) <= len {
                let b0 = block.get(next).copied().unwrap_or(0);
                let b1 = block.get(next.saturating_add(1)).copied().unwrap_or(0);
                let b2 = block.get(next.saturating_add(2)).copied().unwrap_or(0);
                let h = hash3(b0, b1, b2);
                if let Some(slot) = head.get_mut(h) {
                    *slot = u16::try_from(next).unwrap_or(NO_POS);
                }
                next = next.saturating_add(1);
            }
            pos = end_pos;
        } else {
            let lit = block.get(pos).copied().unwrap_or(0);
            write_fixed_litlen(&mut bw, u16::from(lit))?;
            pos = pos.saturating_add(1);
        }
    }

    // End-of-block symbol (256).
    write_fixed_litlen(&mut bw, 256)?;
    let _ = bw.finish()?;
    Ok(scratch)
}

/// Streaming RFC 1951 raw DEFLATE writer.
#[derive(Debug)]
pub(super) struct DeflateWriter<W: Write> {
    bw: BitWriter<W>,
    buf: Vec<u8>,
}

impl<W: Write> DeflateWriter<W> {
    /// Creates a new streaming DEFLATE writer around `inner`.
    pub(super) fn new(inner: W) -> Self {
        Self {
            bw: BitWriter::new(inner),
            buf: Vec::with_capacity(BLOCK_CAP),
        }
    }

    fn flush_block(&mut self, is_final: bool) -> io::Result<()> {
        let bfinal = u32::from(is_final);
        if self.buf.is_empty() {
            // Emit a minimal final fixed-Huffman block containing only EOB (256).
            self.bw.write_bits(bfinal, 1)?;
            self.bw.write_bits(0b01, 2)?;
            write_fixed_litlen(&mut self.bw, 256)?;
            return Ok(());
        }

        // Compare fixed-Huffman compressed size against stored block size.
        let fixed_payload = encode_fixed_block_tokens(&self.buf)?;
        let stored_overhead = 5usize;
        let use_stored = fixed_payload.len() >= self.buf.len().saturating_add(stored_overhead);

        if use_stored {
            self.bw.write_bits(bfinal, 1)?;
            self.bw.write_bits(0b00, 2)?;
            self.bw.align_to_byte()?;
            let len_u16 = u16::try_from(self.buf.len()).unwrap_or(u16::MAX);
            let nlen_u16 = !len_u16;
            self.bw.write_raw_bytes(&len_u16.to_le_bytes())?;
            self.bw.write_raw_bytes(&nlen_u16.to_le_bytes())?;
            self.bw.write_raw_bytes(&self.buf)?;
        } else {
            self.bw.write_bits(bfinal, 1)?;
            self.bw.write_bits(0b01, 2)?;
            // Re-emit directly into `self.bw` at its current bit offset.
            let mut head = vec![NO_POS; HASH_SIZE];
            let mut pos = 0usize;
            let len = self.buf.len();
            while pos < len {
                let mut matched_len = 0usize;
                let mut matched_dist = 0usize;
                if pos.saturating_add(MIN_MATCH) <= len {
                    let b0 = self.buf.get(pos).copied().unwrap_or(0);
                    let b1 = self.buf.get(pos.saturating_add(1)).copied().unwrap_or(0);
                    let b2 = self.buf.get(pos.saturating_add(2)).copied().unwrap_or(0);
                    let h = hash3(b0, b1, b2);
                    let prev = head.get(h).copied().unwrap_or(NO_POS);
                    if let Some(slot) = head.get_mut(h) {
                        *slot = u16::try_from(pos).unwrap_or(NO_POS);
                    }
                    if prev != NO_POS {
                        let prev_pos = usize::from(prev);
                        let dist = pos.saturating_sub(prev_pos);
                        if dist > 0 && dist <= MAX_DIST {
                            let max_len = MAX_MATCH.min(len.saturating_sub(pos));
                            let mut mlen = 0usize;
                            while mlen < max_len {
                                if self.buf.get(prev_pos.saturating_add(mlen))
                                    == self.buf.get(pos.saturating_add(mlen))
                                {
                                    mlen = mlen.saturating_add(1);
                                } else {
                                    break;
                                }
                            }
                            if mlen >= MIN_MATCH {
                                matched_len = mlen;
                                matched_dist = dist;
                            }
                        }
                    }
                }
                if matched_len >= MIN_MATCH {
                    write_fixed_length(&mut self.bw, matched_len)?;
                    write_fixed_dist(&mut self.bw, matched_dist)?;
                    let end_pos = pos.saturating_add(matched_len);
                    let mut next = pos.saturating_add(1);
                    while next < end_pos && next.saturating_add(MIN_MATCH) <= len {
                        let b0 = self.buf.get(next).copied().unwrap_or(0);
                        let b1 = self.buf.get(next.saturating_add(1)).copied().unwrap_or(0);
                        let b2 = self.buf.get(next.saturating_add(2)).copied().unwrap_or(0);
                        let h = hash3(b0, b1, b2);
                        if let Some(slot) = head.get_mut(h) {
                            *slot = u16::try_from(next).unwrap_or(NO_POS);
                        }
                        next = next.saturating_add(1);
                    }
                    pos = end_pos;
                } else {
                    let lit = self.buf.get(pos).copied().unwrap_or(0);
                    write_fixed_litlen(&mut self.bw, u16::from(lit))?;
                    pos = pos.saturating_add(1);
                }
            }
            write_fixed_litlen(&mut self.bw, 256)?;
        }

        self.buf.clear();
        Ok(())
    }

    /// Finishes the DEFLATE stream and returns `(inner_writer, compressed_bytes)`.
    pub(super) fn finish(mut self) -> io::Result<(W, u64)> {
        self.flush_block(true)?;
        self.bw.finish()
    }
}

impl<W: Write> Write for DeflateWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut offset = 0usize;
        while offset < data.len() {
            let space = BLOCK_CAP.saturating_sub(self.buf.len());
            let take = space.min(data.len().saturating_sub(offset));
            if let Some(slice) = data.get(offset..offset.saturating_add(take)) {
                self.buf.extend_from_slice(slice);
            }
            offset = offset.saturating_add(take);
            if self.buf.len() >= BLOCK_CAP {
                self.flush_block(false)?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
