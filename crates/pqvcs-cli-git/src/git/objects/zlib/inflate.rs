//! Optimized pure-Rust DEFLATE decoder with 64-bit bit buffer, 9-bit Huffman
//! lookup table, static cached fixed Huffman tables, and bulk LZ77 copies.

use std::sync::OnceLock;

const FAST_BITS: u32 = 9;
const FAST_TABLE_SIZE: usize = 1 << FAST_BITS;
const FAST_MASK: usize = FAST_TABLE_SIZE - 1;
const FAST_LEN_MASK: u16 = 0x0f;

pub(super) struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_count: u32,
    pub(super) eof: bool,
}

impl<'a> BitReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
            eof: false,
        }
    }

    #[inline]
    fn refill(&mut self) {
        if self.bit_count >= 56 {
            return;
        }
        if let Some(chunk) = self.data.get(self.pos..).and_then(|s| s.first_chunk::<8>()) {
            let word = u64::from_le_bytes(*chunk);
            let bytes_added = 63u32.saturating_sub(self.bit_count) >> 3;
            let new_bit_count = self.bit_count.saturating_add(bytes_added << 3);
            let mask = 1u64.wrapping_shl(new_bit_count).wrapping_sub(1);
            self.bit_buf = (self.bit_buf | word.wrapping_shl(self.bit_count)) & mask;
            self.pos = self
                .pos
                .saturating_add(usize::try_from(bytes_added).unwrap_or(0));
            self.bit_count = new_bit_count;
            return;
        }
        while self.bit_count <= 56 {
            let Some(&byte) = self.data.get(self.pos) else {
                break;
            };
            self.bit_buf |= u64::from(byte).wrapping_shl(self.bit_count);
            self.pos = self.pos.saturating_add(1);
            self.bit_count = self.bit_count.saturating_add(8);
        }
    }

    #[inline]
    fn ensure_bits(&mut self, count: u32) -> bool {
        if self.bit_count < count {
            self.refill();
        }
        self.bit_count >= count
    }

    #[inline]
    fn consume(&mut self, count: u32) {
        self.bit_buf = self.bit_buf.wrapping_shr(count);
        self.bit_count = self.bit_count.saturating_sub(count);
    }

    #[inline]
    fn read_bit(&mut self) -> Option<u32> {
        if !self.ensure_bits(1) {
            self.eof = true;
            return None;
        }
        let bit = (self.bit_buf & 1) as u32;
        self.consume(1);
        Some(bit)
    }

    #[inline]
    fn read_bits(&mut self, count: u32) -> Option<u32> {
        if count == 0 {
            return Some(0);
        }
        if !self.ensure_bits(count) {
            self.eof = true;
            return None;
        }
        let mask = 1u64.wrapping_shl(count).wrapping_sub(1);
        let value = (self.bit_buf & mask) as u32;
        self.consume(count);
        Some(value)
    }

    pub(super) fn align_byte(&mut self) {
        let discard = self.bit_count & 7;
        if discard != 0 {
            self.consume(discard);
        }
        let unread_bytes = usize::try_from(self.bit_count >> 3).unwrap_or(0);
        self.pos = self.pos.saturating_sub(unread_bytes);
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        debug_assert_eq!(self.bit_count, 0);
        let Some(&lo) = self.data.get(self.pos) else {
            self.eof = true;
            return None;
        };
        let Some(next) = self.pos.checked_add(1) else {
            self.eof = true;
            return None;
        };
        let Some(&hi) = self.data.get(next) else {
            self.eof = true;
            return None;
        };
        self.pos = self.pos.checked_add(2)?;
        Some(u16::from_le_bytes([lo, hi]))
    }

    pub(super) fn read_slice(&mut self, len: usize) -> Option<&'a [u8]> {
        debug_assert_eq!(self.bit_count, 0);
        let Some(end) = self.pos.checked_add(len) else {
            self.eof = true;
            return None;
        };
        let Some(slice) = self.data.get(self.pos..end) else {
            self.eof = true;
            return None;
        };
        self.pos = end;
        Some(slice)
    }

    pub(super) fn is_at_end(&self) -> bool {
        self.bit_count == 0 && self.pos == self.data.len()
    }
}

struct HuffmanTable {
    /// 9-bit primary lookup table packing `(symbol << 4) | len` (`len == 0`
    /// indicates a 10..15-bit code or invalid prefix).
    fast: [u16; FAST_TABLE_SIZE],
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            let bits = usize::from(len);
            let slot = counts.get_mut(bits)?;
            *slot = slot.checked_add(1)?;
        }
        if counts.get(1..)?.iter().all(|&c| c == 0) {
            return None;
        }
        let mut left: i32 = 1;
        for &count in counts.get(1..)? {
            left = left.checked_mul(2)?.checked_sub(i32::from(count))?;
            if left < 0 {
                return None;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..counts.len() {
            *offsets.get_mut(bits)? = total;
            total = total.checked_add(*counts.get(bits)?)?;
        }
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..counts.len() {
            let prev_count = if bits == 1 {
                0u32
            } else {
                u32::from(*counts.get(bits.saturating_sub(1))?)
            };
            code = code.checked_add(prev_count)?.checked_mul(2)?;
            *next_code.get_mut(bits)? = code;
        }
        let mut symbols = vec![0u16; usize::from(total)];
        let mut fast = [0u16; FAST_TABLE_SIZE];
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let bits = usize::from(len);
            let offset = offsets.get_mut(bits)?;
            let idx = usize::from(*offset);
            let sym_u16 = u16::try_from(sym).ok()?;
            *symbols.get_mut(idx)? = sym_u16;
            *offset = offset.checked_add(1)?;

            let len_u32 = u32::from(len);
            if len_u32 <= FAST_BITS {
                let code_slot = next_code.get_mut(bits)?;
                let c = *code_slot;
                *code_slot = code_slot.checked_add(1)?;
                let rev = c.reverse_bits().wrapping_shr(32u32.saturating_sub(len_u32));
                let step = 1usize.wrapping_shl(len_u32);
                let entry = (sym_u16 << 4) | u16::from(len);
                let mut table_idx = usize::try_from(rev).ok()?;
                while table_idx < FAST_TABLE_SIZE {
                    *fast.get_mut(table_idx)? = entry;
                    table_idx = table_idx.saturating_add(step);
                }
            }
        }
        Some(Self {
            fast,
            counts,
            symbols,
        })
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Option<u16> {
        if reader.bit_count < FAST_BITS {
            reader.refill();
        }
        let peek = (reader.bit_buf as usize) & FAST_MASK;
        let entry = *self.fast.get(peek)?;
        let len = u32::from(entry & FAST_LEN_MASK);
        if len != 0 {
            if len > reader.bit_count {
                reader.eof = true;
                return None;
            }
            reader.consume(len);
            return Some(entry >> 4);
        }
        self.decode_slow(reader)
    }

    #[cold]
    fn decode_slow(&self, reader: &mut BitReader<'_>) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for &count in self.counts.get(1..)? {
            code |= i32::try_from(reader.read_bit()?).ok()?;
            let count_i32 = i32::from(count);
            if code.checked_sub(count_i32)? < first {
                let delta = code.checked_sub(first)?;
                let pos = usize::try_from(index.checked_add(delta)?).ok()?;
                return self.symbols.get(pos).copied();
            }
            index = index.checked_add(count_i32)?;
            first = first.checked_add(count_i32)?.checked_mul(2)?;
            code = code.checked_mul(2)?;
        }
        None
    }
}

struct FixedHuffmanTables {
    lit: HuffmanTable,
    dist: HuffmanTable,
}

static FIXED_HUFFMAN_TABLES: OnceLock<Option<FixedHuffmanTables>> = OnceLock::new();

fn fixed_huffman_tables() -> Option<&'static FixedHuffmanTables> {
    FIXED_HUFFMAN_TABLES
        .get_or_init(|| {
            let mut lit_lengths = [0u8; 288];
            lit_lengths.get_mut(..144)?.fill(8);
            lit_lengths.get_mut(144..256)?.fill(9);
            lit_lengths.get_mut(256..280)?.fill(7);
            lit_lengths.get_mut(280..288)?.fill(8);
            let dist_lengths = [5u8; 32];
            Some(FixedHuffmanTables {
                lit: HuffmanTable::from_lengths(&lit_lengths)?,
                dist: HuffmanTable::from_lengths(&dist_lengths)?,
            })
        })
        .as_ref()
}

#[inline]
fn copy_lz77(out: &mut Vec<u8>, distance: usize, copy_len: usize) -> Option<()> {
    if copy_len == 0 {
        return Some(());
    }
    let start = out.len().checked_sub(distance)?;
    if copy_len <= distance {
        let end = start.checked_add(copy_len)?;
        out.extend_from_within(start..end);
    } else if distance == 1 {
        let byte = *out.get(start)?;
        out.resize(out.len().checked_add(copy_len)?, byte);
    } else {
        out.reserve(copy_len);
        let mut rem = copy_len;
        let mut chunk = distance;
        while rem > 0 {
            let take = rem.min(chunk);
            let end = start.checked_add(take)?;
            out.extend_from_within(start..end);
            rem = rem.saturating_sub(take);
            chunk = chunk.saturating_mul(2);
        }
    }
    Some(())
}

fn inflate_huffman_block(
    reader: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: Option<&HuffmanTable>,
    out: &mut Vec<u8>,
    max_out: usize,
    stop_at_cap: bool,
) -> Option<()> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        if stop_at_cap && out.len() >= max_out {
            return Some(());
        }
        let sym = litlen.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_out {
                    return None;
                }
                out.push(u8::try_from(sym).ok()?);
            }
            256 => return Some(()),
            257..=285 => {
                let idx = usize::from(sym.checked_sub(257)?);
                let extra = *LEN_EXTRA.get(idx)?;
                let length = LEN_BASE
                    .get(idx)?
                    .checked_add(usize::try_from(reader.read_bits(extra)?).ok()?)?;
                let dist_sym = usize::from(dist?.decode(reader)?);
                let dist_extra = *DIST_EXTRA.get(dist_sym)?;
                let distance = DIST_BASE
                    .get(dist_sym)?
                    .checked_add(usize::try_from(reader.read_bits(dist_extra)?).ok()?)?;
                if distance == 0 || distance > out.len() {
                    return None;
                }
                let remaining = max_out.saturating_sub(out.len());
                let copy_len = if stop_at_cap {
                    length.min(remaining)
                } else {
                    if length > remaining {
                        return None;
                    }
                    length
                };
                copy_lz77(out, distance, copy_len)?;
            }
            _ => return None,
        }
    }
}

pub(super) fn validate_zlib_header(compressed: &[u8]) -> Option<&[u8]> {
    let cmf = *compressed.first()?;
    let flg = *compressed.get(1)?;
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 {
        return None;
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)).checked_rem(31)? != 0 {
        return None;
    }
    // Preset dictionaries (FDICT) are never used by Git loose objects.
    if (flg & 0x20) != 0 {
        return None;
    }
    compressed.get(2..)
}

pub(super) fn inflate_deflate(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_out: usize,
    stop_at_cap: bool,
) -> Option<()> {
    loop {
        if stop_at_cap && out.len() >= max_out {
            break;
        }
        let bfinal = reader.read_bit()?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = reader.read_u16_le()?;
                let nlen = reader.read_u16_le()?;
                if len != !nlen {
                    return None;
                }
                let block_len = usize::from(len);
                let remaining = max_out.saturating_sub(out.len());
                if stop_at_cap {
                    let needed = block_len.min(remaining);
                    out.extend_from_slice(reader.read_slice(needed)?);
                    if out.len() < max_out {
                        let skip = block_len.checked_sub(needed)?;
                        reader.read_slice(skip)?;
                    }
                } else {
                    if block_len > remaining {
                        return None;
                    }
                    out.extend_from_slice(reader.read_slice(block_len)?);
                }
            }
            1 => {
                let fixed = fixed_huffman_tables()?;
                inflate_huffman_block(
                    reader,
                    &fixed.lit,
                    Some(&fixed.dist),
                    out,
                    max_out,
                    stop_at_cap,
                )?;
            }
            2 => {
                const CL_ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let hlit = usize::try_from(reader.read_bits(5)?)
                    .ok()?
                    .checked_add(257)?;
                let hdist = usize::try_from(reader.read_bits(5)?).ok()?.checked_add(1)?;
                let hclen = usize::try_from(reader.read_bits(4)?).ok()?.checked_add(4)?;
                if hlit > 286 || hdist > 32 || hclen > 19 {
                    return None;
                }
                let mut cl_lengths = [0u8; 19];
                for &slot in CL_ORDER.get(..hclen)? {
                    *cl_lengths.get_mut(slot)? = u8::try_from(reader.read_bits(3)?).ok()?;
                }
                let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;
                let total = hlit.checked_add(hdist)?;
                let mut lengths = [0u8; 318];
                let mut len_pos = 0usize;
                while len_pos < total {
                    let sym = cl_table.decode(reader)?;
                    match sym {
                        0..=15 => {
                            *lengths.get_mut(len_pos)? = u8::try_from(sym).ok()?;
                            len_pos = len_pos.checked_add(1)?;
                        }
                        16 => {
                            let prev_idx = len_pos.checked_sub(1)?;
                            let prev = *lengths.get(prev_idx)?;
                            let repeat =
                                usize::try_from(reader.read_bits(2)?).ok()?.checked_add(3)?;
                            let new_len = len_pos.checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.get_mut(len_pos..new_len)?.fill(prev);
                            len_pos = new_len;
                        }
                        17 => {
                            let repeat =
                                usize::try_from(reader.read_bits(3)?).ok()?.checked_add(3)?;
                            let new_len = len_pos.checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.get_mut(len_pos..new_len)?.fill(0);
                            len_pos = new_len;
                        }
                        18 => {
                            let repeat = usize::try_from(reader.read_bits(7)?)
                                .ok()?
                                .checked_add(11)?;
                            let new_len = len_pos.checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.get_mut(len_pos..new_len)?.fill(0);
                            len_pos = new_len;
                        }
                        _ => return None,
                    }
                }
                let lit_table = HuffmanTable::from_lengths(lengths.get(..hlit)?)?;
                let dist_table = HuffmanTable::from_lengths(lengths.get(hlit..total)?);
                inflate_huffman_block(
                    reader,
                    &lit_table,
                    dist_table.as_ref(),
                    out,
                    max_out,
                    stop_at_cap,
                )?;
            }
            _ => return None,
        }
        if bfinal == 1 {
            break;
        }
    }
    Some(())
}
