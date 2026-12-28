//! Self-describing Zstd compression framing for on-disk `.ord/wc-state`.
//!
//! Canonical `pqvcs/wcstate/v1` payloads always begin with the ASCII domain tag
//! `pqvcs/wcstate/v1\0`, so a leading NUL byte unambiguously distinguishes
//! compressed on-disk `.ord/wc-state` files from legacy uncompressed files:
//!
//! ```text
//! [0x00] [b"ORDWC\x01" (6 bytes)] [codec: u8] [uncompressed_len: u32 BE] [compressed payload...]
//! ```
//!
//! When compression is disabled (`ORD_WC_STATE_COMPRESSION=0`) or does not
//! strictly reduce total on-disk byte size below the raw canonical payload,
//! writers store the raw canonical bytes verbatim.

use std::borrow::Cow;
use std::io;
use std::path::Path;

use pqvcs_kernel::DecodeError;

use crate::error::CliError;

use super::invalid;

/// Leading NUL + 6-byte versioned magic tag for compressed `.ord/wc-state` files.
pub(super) const WC_STATE_MAGIC: &[u8; 7] = b"\0ORDWC\x01";

/// Fixed header size: 7-byte magic + 1-byte codec + 4-byte BE uncompressed length.
pub(super) const WC_STATE_HEADER_LEN: usize = 12;

/// Zstandard codec tag for compressed `.ord/wc-state` files.
pub(super) const WC_STATE_COMP_ZSTD: u8 = 1;

/// Maximum allowed decompressed `.ord/wc-state` length (256 MiB, matching
/// `pqvcs-kernel`'s bounded object codec cap).
pub(super) const MAX_WC_STATE_LEN: u64 = pqvcs_kernel::store::fs::MAX_OBJECT_LEN;

/// Environment variable that disables on-disk Zstd framing for `.ord/wc-state`
/// when set to `"0"` (mirroring `ORD_LOOSE_COMPRESSION=0`).
pub(super) const WC_STATE_COMPRESSION_ENV: &str = "ORD_WC_STATE_COMPRESSION";

/// Error returned while unwrapping an on-disk `.ord/wc-state` compression frame.
#[derive(Debug)]
pub(super) enum FrameDecodeError {
    Corrupt(DecodeError),
    Io(io::Error),
}

impl FrameDecodeError {
    pub(super) fn into_cli_error(self, file: &Path) -> CliError {
        match self {
            Self::Corrupt(err) => {
                CliError::corrupt_local_metadata(file, format!("corrupt wc-state: {err}"))
            }
            Self::Io(err) => CliError::io(file, err),
        }
    }
}

/// Encodes canonical `pqvcs/wcstate/v1` bytes for on-disk storage, returning a
/// NUL-prefixed Zstd-framed payload when compression is enabled and strictly
/// smaller than `canonical`, or borrowing `canonical` raw otherwise.
pub(super) fn encode_wc_state_bytes(canonical: &[u8]) -> Cow<'_, [u8]> {
    let disabled = crate::env::var_os(WC_STATE_COMPRESSION_ENV).is_some_and(|v| v == "0");
    encode_wc_state_bytes_with_opt_out(canonical, disabled)
}

pub(super) fn encode_wc_state_bytes_with_opt_out(
    canonical: &[u8],
    disabled: bool,
) -> Cow<'_, [u8]> {
    if disabled || canonical.len() <= WC_STATE_HEADER_LEN {
        return Cow::Borrowed(canonical);
    }
    let Ok(uncompressed_len) = u32::try_from(canonical.len()) else {
        return Cow::Borrowed(canonical);
    };
    let Ok(compressed) = pqvcs_kernel::store::compress_zstd_fast(canonical) else {
        return Cow::Borrowed(canonical);
    };
    let Some(framed_len) = WC_STATE_HEADER_LEN.checked_add(compressed.len()) else {
        return Cow::Borrowed(canonical);
    };
    if framed_len >= canonical.len() {
        return Cow::Borrowed(canonical);
    }
    let mut out = Vec::with_capacity(framed_len);
    out.extend_from_slice(WC_STATE_MAGIC);
    out.push(WC_STATE_COMP_ZSTD);
    out.extend_from_slice(&uncompressed_len.to_be_bytes());
    out.extend_from_slice(&compressed);
    Cow::Owned(out)
}

/// Decodes on-disk `.ord/wc-state` bytes into canonical `pqvcs/wcstate/v1`
/// bytes. Legacy uncompressed files (not starting with NUL) are borrowed
/// unchanged; NUL-prefixed compressed files are validated and decompressed
/// into a bounded buffer capped by [`MAX_WC_STATE_LEN`].
pub(super) fn decode_wc_state_bytes(disk_bytes: &[u8]) -> Result<Cow<'_, [u8]>, FrameDecodeError> {
    if disk_bytes.first() != Some(&0) {
        return Ok(Cow::Borrowed(disk_bytes));
    }
    let header = disk_bytes
        .get(..WC_STATE_HEADER_LEN)
        .ok_or(FrameDecodeError::Corrupt(DecodeError::Truncated))?;
    if header.get(..7) != Some(WC_STATE_MAGIC.as_slice()) {
        return Err(FrameDecodeError::Corrupt(invalid(
            "wc-state compression magic",
        )));
    }
    let codec = *header
        .get(7)
        .ok_or(FrameDecodeError::Corrupt(DecodeError::Truncated))?;
    if codec != WC_STATE_COMP_ZSTD {
        return Err(FrameDecodeError::Corrupt(invalid(
            "wc-state compression codec",
        )));
    }
    let len_bytes: [u8; 4] = header
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .ok_or(FrameDecodeError::Corrupt(DecodeError::Truncated))?;
    let uncompressed_len = u32::from_be_bytes(len_bytes);
    if uncompressed_len == 0 || u64::from(uncompressed_len) > MAX_WC_STATE_LEN {
        return Err(FrameDecodeError::Corrupt(invalid(
            "wc-state uncompressed length",
        )));
    }
    let uncompressed_usize = usize::try_from(uncompressed_len)
        .map_err(|_| FrameDecodeError::Corrupt(invalid("wc-state uncompressed length")))?;
    let payload = disk_bytes
        .get(WC_STATE_HEADER_LEN..)
        .filter(|p| !p.is_empty())
        .ok_or(FrameDecodeError::Corrupt(DecodeError::Truncated))?;

    let decompressed = pqvcs_kernel::store::decompress_zstd_exact(payload, uncompressed_usize)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::OutOfMemory {
                FrameDecodeError::Io(err)
            } else {
                FrameDecodeError::Corrupt(invalid("wc-state compressed payload"))
            }
        })?;
    Ok(Cow::Owned(decompressed))
}
