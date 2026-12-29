//! Independent reference decoder for self-describing loose-object framing
//! (`\0ORDLO\x01`), written directly from `docs/format-spec/02-objects.md`
//! Section 2.8 without calling `pqvcs_kernel`.

use super::hash::digest_by_name;

/// Leading NUL + 6-byte versioned magic tag (`00 4f 52 44 4c 4f 01`).
pub const LOOSE_MAGIC: &[u8; 7] = b"\0ORDLO\x01";

/// Fixed header size: 7-byte magic + 1-byte codec + 4-byte BE uncompressed length.
pub const LOOSE_HEADER_LEN: usize = 12;

/// Decode-only legacy LZ4 block codec identifier.
pub const LOOSE_COMP_LZ4: u8 = 1;

/// Default Zstandard frame codec identifier.
pub const LOOSE_COMP_ZSTD: u8 = 2;

/// Maximum permitted uncompressed object size (256 MiB).
pub const MAX_OBJECT_LEN: u64 = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LooseDecodeError {
    TruncatedHeader,
    BadMagic,
    UnknownCodec(u8),
    LengthExceedsMax,
    EmptyPayload,
    DecompressFailed,
    LengthMismatch,
    HashMismatch,
}

impl LooseDecodeError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TruncatedHeader => "truncated-header",
            Self::BadMagic => "bad-magic",
            Self::UnknownCodec(_) => "unknown-codec",
            Self::LengthExceedsMax => "length-exceeds-max",
            Self::EmptyPayload => "empty-payload",
            Self::DecompressFailed => "decompress-failed",
            Self::LengthMismatch => "length-mismatch",
            Self::HashMismatch => "hash-mismatch",
        }
    }
}

/// Decodes on-disk loose object bytes according to `docs/format-spec/02-objects.md`
/// Section 2.8.
///
/// Files whose first byte is not `0x00` (including empty files) are returned
/// unchanged as raw canonical bytes. Files starting with `0x00` must carry a
/// valid 12-byte `\0ORDLO\x01` header and a valid compressed payload whose
/// decompressed length equals the header's `uncompressed_len` and does not
/// exceed `MAX_OBJECT_LEN`.
pub fn decode_loose_bytes(disk_bytes: &[u8]) -> Result<Vec<u8>, LooseDecodeError> {
    if disk_bytes.first() != Some(&0) {
        return Ok(disk_bytes.to_vec());
    }

    let header = disk_bytes
        .get(..LOOSE_HEADER_LEN)
        .ok_or(LooseDecodeError::TruncatedHeader)?;
    if header.get(..7) != Some(LOOSE_MAGIC.as_slice()) {
        return Err(LooseDecodeError::BadMagic);
    }

    let codec = *header.get(7).ok_or(LooseDecodeError::TruncatedHeader)?;
    let len_bytes: [u8; 4] = header
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .ok_or(LooseDecodeError::TruncatedHeader)?;
    let uncompressed_len = u32::from_be_bytes(len_bytes);
    if u64::from(uncompressed_len) > MAX_OBJECT_LEN {
        return Err(LooseDecodeError::LengthExceedsMax);
    }
    let uncompressed_usize =
        usize::try_from(uncompressed_len).map_err(|_| LooseDecodeError::LengthExceedsMax)?;

    let payload = disk_bytes
        .get(LOOSE_HEADER_LEN..)
        .ok_or(LooseDecodeError::TruncatedHeader)?;

    match codec {
        LOOSE_COMP_LZ4 => {
            if payload.is_empty() && uncompressed_usize > 0 {
                return Err(LooseDecodeError::EmptyPayload);
            }
            let out = lz4_flex::block::decompress(payload, uncompressed_usize)
                .map_err(|_| LooseDecodeError::DecompressFailed)?;
            if out.len() != uncompressed_usize {
                return Err(LooseDecodeError::LengthMismatch);
            }
            Ok(out)
        }
        LOOSE_COMP_ZSTD => {
            if payload.is_empty() {
                return Err(LooseDecodeError::EmptyPayload);
            }
            let mut out = Vec::new();
            out.try_reserve_exact(uncompressed_usize)
                .map_err(|_| LooseDecodeError::LengthExceedsMax)?;
            out.resize(uncompressed_usize, 0);

            let mut decompressor =
                zstd::bulk::Decompressor::new().map_err(|_| LooseDecodeError::DecompressFailed)?;
            let written = decompressor
                .decompress_to_buffer(payload, &mut out)
                .map_err(|_| LooseDecodeError::DecompressFailed)?;
            if written != uncompressed_usize {
                return Err(LooseDecodeError::LengthMismatch);
            }
            Ok(out)
        }
        other => Err(LooseDecodeError::UnknownCodec(other)),
    }
}

/// Decodes on-disk loose object bytes and verifies that `H(canonical)` equals
/// `expected_digest` for `alg_name` (`"sha384"` or `"sha512"`).
pub fn decode_and_verify(
    alg_name: &str,
    expected_digest: &[u8],
    disk_bytes: &[u8],
) -> Result<Vec<u8>, LooseDecodeError> {
    let canonical = decode_loose_bytes(disk_bytes)?;
    let actual_digest = digest_by_name(alg_name, &canonical);
    if actual_digest.as_slice() != expected_digest {
        return Err(LooseDecodeError::HashMismatch);
    }
    Ok(canonical)
}
