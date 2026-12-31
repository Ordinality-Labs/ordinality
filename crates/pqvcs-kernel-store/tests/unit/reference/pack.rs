//! Independent reference decoder for draft v1/v2/v3 packfiles (`.pack`),
//! sorted pack indexes (`.idx`), and custom LEB128 byte-delta streams,
//! written directly from `docs/m2/format.md` Section 10 without calling
//! `pqvcs_kernel`.

use super::hash::{digest_by_name, lower_hex};

pub const PACK_MAGIC_V1: &[u8; 8] = b"ORDPACK\x01";
pub const PACK_MAGIC_V2: &[u8; 8] = b"ORDPACK\x02";
pub const PACK_MAGIC_V3: &[u8; 8] = b"ORDPACK\x03";
pub const IDX_MAGIC: &[u8; 8] = b"ORDPIDX\x01";

pub const HEADER_LEN: usize = 16;
pub const TRAILER_LEN: usize = 4;
pub const ENTRY_HEADER_LEN: usize = 9;
pub const ENTRY_CRC_LEN: usize = 4;
pub const IDX_RECORD_META_LEN: usize = 16;

pub const COMP_RAW: u8 = 0;
pub const COMP_LZ4: u8 = 1;
pub const COMP_OFS_DELTA_RAW: u8 = 2;
pub const COMP_OFS_DELTA_LZ4: u8 = 3;
pub const COMP_ZSTD: u8 = 4;
pub const COMP_OFS_DELTA_ZSTD: u8 = 5;

pub const MAX_DELTA_CHAIN_DEPTH: usize = 32;
pub const MAX_IDX_LEN: usize = 256 << 20;
pub const MAX_OBJECT_LEN: usize = 256 << 20;
pub const ZERO_COPY_LEN: usize = 0x1_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackAlg {
    Sha384,
    Sha512,
}

impl PackAlg {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Sha384),
            2 => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn id_byte(self) -> u8 {
        match self {
            Self::Sha384 => 1,
            Self::Sha512 => 2,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaDecodeError {
    Truncated,
    VarintOverflow,
    BaseLengthMismatch,
    OutputTooLarge,
    InvalidOpcode,
    CopyOutOfBounds,
    OutputLengthMismatch,
}

impl DeltaDecodeError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Truncated => "truncated",
            Self::VarintOverflow => "varint-overflow",
            Self::BaseLengthMismatch => "base-length-mismatch",
            Self::OutputTooLarge => "output-too-large",
            Self::InvalidOpcode => "invalid-opcode",
            Self::CopyOutOfBounds => "copy-out-of-bounds",
            Self::OutputLengthMismatch => "output-length-mismatch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackDecodeError {
    Truncated,
    TooLarge,
    BadMagic,
    UnknownAlgorithm,
    DigestLengthMismatch,
    LengthMismatch,
    CrcMismatch,
    UnsortedIndex,
    AlgorithmMismatch,
    UnknownCompression,
    DeltaInV1Pack,
    ZstdInNonV3Pack,
    InvalidBaseOffset,
    DeltaChainTooDeep,
    Lz4DecompressFailed,
    ZstdDecompressFailed,
    Delta(DeltaDecodeError),
    HashMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefIndexRecord {
    pub digest: Vec<u8>,
    pub offset: u64,
    pub stored_len: u32,
    pub uncompressed_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefIndex {
    pub alg: PackAlg,
    pub records: Vec<RefIndexRecord>,
}

impl RefIndex {
    pub fn lookup(&self, digest: &[u8]) -> Option<&RefIndexRecord> {
        self.records
            .binary_search_by(|r| r.digest.as_slice().cmp(digest))
            .ok()
            .map(|i| &self.records[i])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefPack<'a> {
    pub version: u8,
    pub alg: PackAlg,
    pub object_count: u32,
    pub bytes: &'a [u8],
}

fn read_u32_be(slice: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(slice.try_into().ok()?))
}

fn read_u64_be(slice: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(slice.try_into().ok()?))
}

fn decompress_zstd_exact(
    compressed: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>, PackDecodeError> {
    if expected_len > MAX_OBJECT_LEN {
        return Err(PackDecodeError::TooLarge);
    }
    if compressed.is_empty() {
        return Err(PackDecodeError::ZstdDecompressFailed);
    }
    let mut out = vec![0u8; expected_len];
    let mut decompressor =
        zstd::bulk::Decompressor::new().map_err(|_| PackDecodeError::ZstdDecompressFailed)?;
    let written = decompressor
        .decompress_to_buffer(compressed, &mut out)
        .map_err(|_| PackDecodeError::ZstdDecompressFailed)?;
    if written != expected_len {
        return Err(PackDecodeError::LengthMismatch);
    }
    Ok(out)
}

fn read_varint(input: &[u8], pos: &mut usize) -> Result<u64, DeltaDecodeError> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let b = *input.get(*pos).ok_or(DeltaDecodeError::Truncated)?;
        *pos += 1;
        if shift >= 64 {
            return Err(DeltaDecodeError::VarintOverflow);
        }
        let low = u64::from(b & 0x7F);
        let shifted = low
            .checked_shl(shift)
            .ok_or(DeltaDecodeError::VarintOverflow)?;
        if (shifted >> shift) != low {
            return Err(DeltaDecodeError::VarintOverflow);
        }
        val |= shifted;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Independent reference decoder for the LEB128 copy-and-insert delta format.
pub fn apply_delta(
    base: &[u8],
    delta: &[u8],
    max_output_len: usize,
) -> Result<Vec<u8>, DeltaDecodeError> {
    let mut pos = 0usize;
    let base_len_u64 = read_varint(delta, &mut pos)?;
    let target_len_u64 = read_varint(delta, &mut pos)?;

    let base_len =
        usize::try_from(base_len_u64).map_err(|_| DeltaDecodeError::BaseLengthMismatch)?;
    if base_len != base.len() {
        return Err(DeltaDecodeError::BaseLengthMismatch);
    }
    let target_len =
        usize::try_from(target_len_u64).map_err(|_| DeltaDecodeError::OutputTooLarge)?;
    if target_len > max_output_len {
        return Err(DeltaDecodeError::OutputTooLarge);
    }

    let mut out = Vec::with_capacity(target_len);
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;

        if cmd & 0x80 != 0 {
            let mut copy_off: u32 = 0;
            let mut copy_len: u32 = 0;
            for bit in 0..4u32 {
                if cmd & (1u8 << bit) != 0 {
                    let b = *delta.get(pos).ok_or(DeltaDecodeError::Truncated)?;
                    pos += 1;
                    copy_off |= u32::from(b) << (bit * 8);
                }
            }
            for bit in 0..3u32 {
                if cmd & (1u8 << (bit + 4)) != 0 {
                    let b = *delta.get(pos).ok_or(DeltaDecodeError::Truncated)?;
                    pos += 1;
                    copy_len |= u32::from(b) << (bit * 8);
                }
            }

            let len = if copy_len == 0 {
                ZERO_COPY_LEN
            } else {
                usize::try_from(copy_len).map_err(|_| DeltaDecodeError::CopyOutOfBounds)?
            };
            let off = usize::try_from(copy_off).map_err(|_| DeltaDecodeError::CopyOutOfBounds)?;
            let end = off
                .checked_add(len)
                .ok_or(DeltaDecodeError::CopyOutOfBounds)?;
            let src = base
                .get(off..end)
                .ok_or(DeltaDecodeError::CopyOutOfBounds)?;
            if out.len().checked_add(len).is_none_or(|n| n > target_len) {
                return Err(DeltaDecodeError::OutputLengthMismatch);
            }
            out.extend_from_slice(src);
        } else if cmd != 0 {
            let lit_len = usize::from(cmd);
            let end = pos
                .checked_add(lit_len)
                .ok_or(DeltaDecodeError::Truncated)?;
            let lits = delta.get(pos..end).ok_or(DeltaDecodeError::Truncated)?;
            pos = end;
            if out
                .len()
                .checked_add(lit_len)
                .is_none_or(|n| n > target_len)
            {
                return Err(DeltaDecodeError::OutputLengthMismatch);
            }
            out.extend_from_slice(lits);
        } else {
            return Err(DeltaDecodeError::InvalidOpcode);
        }
    }

    if out.len() != target_len {
        return Err(DeltaDecodeError::OutputLengthMismatch);
    }
    Ok(out)
}

/// Parses and validates a `.idx` file from bytes.
pub fn parse_idx(bytes: &[u8]) -> Result<RefIndex, PackDecodeError> {
    if bytes.len() > MAX_IDX_LEN {
        return Err(PackDecodeError::TooLarge);
    }
    if bytes.len() < HEADER_LEN + TRAILER_LEN {
        return Err(PackDecodeError::Truncated);
    }
    if &bytes[..8] != IDX_MAGIC {
        return Err(PackDecodeError::BadMagic);
    }
    let alg = PackAlg::from_byte(bytes[8]).ok_or(PackDecodeError::UnknownAlgorithm)?;
    let digest_len = usize::from(bytes[9]);
    if digest_len != alg.digest_len() {
        return Err(PackDecodeError::DigestLengthMismatch);
    }
    let count = usize::try_from(read_u32_be(&bytes[12..16]).ok_or(PackDecodeError::Truncated)?)
        .map_err(|_| PackDecodeError::LengthMismatch)?;
    let record_len = digest_len + IDX_RECORD_META_LEN;
    let expected_len = HEADER_LEN
        .checked_add(
            count
                .checked_mul(record_len)
                .ok_or(PackDecodeError::LengthMismatch)?,
        )
        .and_then(|n| n.checked_add(TRAILER_LEN))
        .ok_or(PackDecodeError::LengthMismatch)?;
    if bytes.len() != expected_len {
        return Err(PackDecodeError::LengthMismatch);
    }

    let body_end = bytes.len() - TRAILER_LEN;
    let expected_crc = read_u32_be(&bytes[body_end..]).ok_or(PackDecodeError::Truncated)?;
    if crc32c::crc32c(&bytes[..body_end]) != expected_crc {
        return Err(PackDecodeError::CrcMismatch);
    }

    let mut records = Vec::with_capacity(count);
    let mut prev_digest: Option<&[u8]> = None;
    for i in 0..count {
        let start = HEADER_LEN + i * record_len;
        let digest = &bytes[start..start + digest_len];
        if let Some(prev) = prev_digest
            && prev >= digest
        {
            return Err(PackDecodeError::UnsortedIndex);
        }
        prev_digest = Some(digest);
        let meta = &bytes[start + digest_len..start + record_len];
        let offset = read_u64_be(&meta[0..8]).ok_or(PackDecodeError::Truncated)?;
        let stored_len = read_u32_be(&meta[8..12]).ok_or(PackDecodeError::Truncated)?;
        let uncompressed_len = read_u32_be(&meta[12..16]).ok_or(PackDecodeError::Truncated)?;
        records.push(RefIndexRecord {
            digest: digest.to_vec(),
            offset,
            stored_len,
            uncompressed_len,
        });
    }

    Ok(RefIndex { alg, records })
}

/// Parses and validates a `.pack` file's header and file-level CRC32C trailer.
pub fn parse_pack(bytes: &[u8]) -> Result<RefPack<'_>, PackDecodeError> {
    if bytes.len() < HEADER_LEN + TRAILER_LEN {
        return Err(PackDecodeError::Truncated);
    }
    let version = match &bytes[..8] {
        m if m == PACK_MAGIC_V1 => 1,
        m if m == PACK_MAGIC_V2 => 2,
        m if m == PACK_MAGIC_V3 => 3,
        _ => return Err(PackDecodeError::BadMagic),
    };
    let alg = PackAlg::from_byte(bytes[8]).ok_or(PackDecodeError::UnknownAlgorithm)?;
    let object_count = read_u32_be(&bytes[12..16]).ok_or(PackDecodeError::Truncated)?;

    let body_end = bytes.len() - TRAILER_LEN;
    let expected_crc = read_u32_be(&bytes[body_end..]).ok_or(PackDecodeError::Truncated)?;
    if crc32c::crc32c(&bytes[..body_end]) != expected_crc {
        return Err(PackDecodeError::CrcMismatch);
    }

    Ok(RefPack {
        version,
        alg,
        object_count,
        bytes,
    })
}

enum RefFrame {
    Full(Vec<u8>),
    Delta {
        base_offset: u64,
        expected_len: usize,
        delta: Vec<u8>,
    },
}

impl<'a> RefPack<'a> {
    /// Computes the canonical filename stem `pack-<32-hex>` from the first 16
    /// bytes of `H(entire .pack file including 4-byte file CRC32C trailer)`.
    pub fn pack_stem(&self) -> String {
        let digest = digest_by_name(self.alg.name(), self.bytes);
        format!("pack-{}", lower_hex(&digest[..16]))
    }

    fn decode_frame(
        &self,
        offset: u64,
        expected_record: Option<&RefIndexRecord>,
    ) -> Result<RefFrame, PackDecodeError> {
        let off = usize::try_from(offset).map_err(|_| PackDecodeError::Truncated)?;
        let hdr = self
            .bytes
            .get(off..off + ENTRY_HEADER_LEN)
            .ok_or(PackDecodeError::Truncated)?;
        let comp = hdr[0];
        let uncompressed_len = read_u32_be(&hdr[1..5]).ok_or(PackDecodeError::Truncated)?;
        let stored_len = read_u32_be(&hdr[5..9]).ok_or(PackDecodeError::Truncated)?;

        if let Some(rec) = expected_record
            && (uncompressed_len != rec.uncompressed_len || stored_len != rec.stored_len)
        {
            return Err(PackDecodeError::LengthMismatch);
        }

        let uncompressed_usize =
            usize::try_from(uncompressed_len).map_err(|_| PackDecodeError::TooLarge)?;
        let stored_usize = usize::try_from(stored_len).map_err(|_| PackDecodeError::TooLarge)?;
        if uncompressed_usize > MAX_OBJECT_LEN || stored_usize > MAX_OBJECT_LEN {
            return Err(PackDecodeError::TooLarge);
        }

        let payload_start = off
            .checked_add(ENTRY_HEADER_LEN)
            .ok_or(PackDecodeError::Truncated)?;
        let crc_start = payload_start
            .checked_add(stored_usize)
            .ok_or(PackDecodeError::Truncated)?;
        let frame_end = crc_start
            .checked_add(ENTRY_CRC_LEN)
            .ok_or(PackDecodeError::Truncated)?;
        let entry_body = self
            .bytes
            .get(off..crc_start)
            .ok_or(PackDecodeError::Truncated)?;
        let crc_bytes = self
            .bytes
            .get(crc_start..frame_end)
            .ok_or(PackDecodeError::Truncated)?;
        let expected_crc = read_u32_be(crc_bytes).ok_or(PackDecodeError::Truncated)?;
        if crc32c::crc32c(entry_body) != expected_crc {
            return Err(PackDecodeError::CrcMismatch);
        }

        let payload = &entry_body[ENTRY_HEADER_LEN..];
        match comp {
            COMP_RAW => {
                if stored_usize != uncompressed_usize {
                    return Err(PackDecodeError::LengthMismatch);
                }
                Ok(RefFrame::Full(payload.to_vec()))
            }
            COMP_LZ4 => {
                let raw = lz4_flex::block::decompress(payload, uncompressed_usize)
                    .map_err(|_| PackDecodeError::Lz4DecompressFailed)?;
                if raw.len() != uncompressed_usize {
                    return Err(PackDecodeError::LengthMismatch);
                }
                Ok(RefFrame::Full(raw))
            }
            COMP_ZSTD => {
                if self.version != 3 {
                    return Err(PackDecodeError::ZstdInNonV3Pack);
                }
                let raw = decompress_zstd_exact(payload, uncompressed_usize)?;
                Ok(RefFrame::Full(raw))
            }
            COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_LZ4 | COMP_OFS_DELTA_ZSTD => {
                if comp == COMP_OFS_DELTA_ZSTD {
                    if self.version != 3 {
                        return Err(PackDecodeError::ZstdInNonV3Pack);
                    }
                } else if self.version < 2 {
                    return Err(PackDecodeError::DeltaInV1Pack);
                }
                let rel_offset = payload
                    .get(..8)
                    .and_then(read_u64_be)
                    .ok_or(PackDecodeError::Truncated)?;
                if rel_offset == 0 {
                    return Err(PackDecodeError::InvalidBaseOffset);
                }
                let base_offset = offset
                    .checked_sub(rel_offset)
                    .ok_or(PackDecodeError::InvalidBaseOffset)?;
                if base_offset < HEADER_LEN as u64 {
                    return Err(PackDecodeError::InvalidBaseOffset);
                }
                let delta = if comp == COMP_OFS_DELTA_RAW {
                    payload[8..].to_vec()
                } else {
                    let raw_delta_len_u32 = payload
                        .get(8..12)
                        .and_then(read_u32_be)
                        .ok_or(PackDecodeError::Truncated)?;
                    let raw_delta_len = usize::try_from(raw_delta_len_u32)
                        .map_err(|_| PackDecodeError::TooLarge)?;
                    if raw_delta_len > MAX_OBJECT_LEN {
                        return Err(PackDecodeError::TooLarge);
                    }
                    if comp == COMP_OFS_DELTA_LZ4 {
                        let decompressed =
                            lz4_flex::block::decompress(&payload[12..], raw_delta_len)
                                .map_err(|_| PackDecodeError::Lz4DecompressFailed)?;
                        if decompressed.len() != raw_delta_len {
                            return Err(PackDecodeError::LengthMismatch);
                        }
                        decompressed
                    } else {
                        decompress_zstd_exact(&payload[12..], raw_delta_len)?
                    }
                };
                Ok(RefFrame::Delta {
                    base_offset,
                    expected_len: uncompressed_usize,
                    delta,
                })
            }
            _ => Err(PackDecodeError::UnknownCompression),
        }
    }

    /// Reads, reconstructs (resolving up to `MAX_DELTA_CHAIN_DEPTH` delta hops),
    /// and hash-verifies one indexed object against `record.digest`.
    pub fn read_object(
        &self,
        idx_alg: PackAlg,
        record: &RefIndexRecord,
    ) -> Result<Vec<u8>, PackDecodeError> {
        if self.alg != idx_alg {
            return Err(PackDecodeError::AlgorithmMismatch);
        }

        let mut chain: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut cur_offset = record.offset;
        let mut bytes = loop {
            let expected = if chain.is_empty() { Some(record) } else { None };
            match self.decode_frame(cur_offset, expected)? {
                RefFrame::Full(raw) => break raw,
                RefFrame::Delta {
                    base_offset,
                    expected_len,
                    delta,
                } => {
                    if chain.len() >= MAX_DELTA_CHAIN_DEPTH {
                        return Err(PackDecodeError::DeltaChainTooDeep);
                    }
                    chain.push((expected_len, delta));
                    cur_offset = base_offset;
                }
            }
        };

        while let Some((expected_len, delta)) = chain.pop() {
            bytes = apply_delta(&bytes, &delta, MAX_OBJECT_LEN).map_err(PackDecodeError::Delta)?;
            if bytes.len() != expected_len {
                return Err(PackDecodeError::LengthMismatch);
            }
        }

        let got = digest_by_name(self.alg.name(), &bytes);
        if got != record.digest {
            return Err(PackDecodeError::HashMismatch);
        }
        Ok(bytes)
    }

    /// Walks every entry sequentially from byte 16 to the file CRC32C trailer,
    /// returning `(offset, comp, uncompressed_len, stored_len)` for each frame.
    pub fn scan_entry_headers(&self) -> Result<Vec<(u64, u8, u32, u32)>, PackDecodeError> {
        let body_end = self.bytes.len() - TRAILER_LEN;
        let mut pos = HEADER_LEN;
        let mut out = Vec::new();
        while pos < body_end {
            let hdr = self
                .bytes
                .get(pos..pos + ENTRY_HEADER_LEN)
                .ok_or(PackDecodeError::Truncated)?;
            let comp = hdr[0];
            let uncompressed_len = read_u32_be(&hdr[1..5]).ok_or(PackDecodeError::Truncated)?;
            let stored_len = read_u32_be(&hdr[5..9]).ok_or(PackDecodeError::Truncated)?;
            let stored_usize =
                usize::try_from(stored_len).map_err(|_| PackDecodeError::TooLarge)?;
            out.push((pos as u64, comp, uncompressed_len, stored_len));
            pos = pos
                .checked_add(ENTRY_HEADER_LEN)
                .and_then(|n| n.checked_add(stored_usize))
                .and_then(|n| n.checked_add(ENTRY_CRC_LEN))
                .ok_or(PackDecodeError::Truncated)?;
        }
        if pos != body_end {
            return Err(PackDecodeError::LengthMismatch);
        }
        Ok(out)
    }
}
