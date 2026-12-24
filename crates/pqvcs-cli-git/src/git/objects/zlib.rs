//! Stored-zlib encoding/decoding and chunked Adler-32 helpers for loose Git objects.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

use pqvcs_kernel::git::GitObjectType;

use super::split_field;

/// Maximum encoded size written through the reusable in-memory scratch buffer
/// before streaming through a `BufWriter` of the same capacity.
#[doc(hidden)]
pub const ZLIB_BUFFER_CAP: usize = 64 * 1024;

#[doc(hidden)]
pub const ADLER_MODULUS: u32 = 65_521;

/// Largest number of bytes that can be accumulated into `u32` Adler-32 state
/// before a modulo reduction is needed without overflowing (RFC 1950 `NMAX`).
#[doc(hidden)]
pub const ADLER_NMAX: usize = 5_552;

#[doc(hidden)]
pub fn adler32_update(mut first: u32, mut second: u32, data: &[u8]) -> (u32, u32) {
    for chunk in data.chunks(ADLER_NMAX) {
        for &byte in chunk {
            first = first.wrapping_add(u32::from(byte));
            second = second.wrapping_add(first);
        }
        first = first.wrapping_rem(ADLER_MODULUS);
        second = second.wrapping_rem(ADLER_MODULUS);
    }
    (first, second)
}

fn stored_zlib_encoded_len(header_len: usize, body_len: usize) -> usize {
    let body_blocks = body_len.div_ceil(usize::from(u16::MAX));
    let total_blocks = body_blocks.saturating_add(1);
    2usize
        .saturating_add(total_blocks.saturating_mul(5))
        .saturating_add(header_len)
        .saturating_add(body_len)
        .saturating_add(4)
}

#[doc(hidden)]
pub fn write_stored_zlib_unbuffered(
    out: &mut impl Write,
    header: &[u8],
    body: &[u8],
) -> io::Result<()> {
    // shortcut: objects are stored uncompressed until Git repacks them; add real deflate if loose objects' size matters before gc.
    out.write_all(&[0x78, 0x01])?;
    let mut blocks = std::iter::once(header)
        .chain(body.chunks(usize::from(u16::MAX)))
        .peekable();
    let mut first = 1u32;
    let mut second = 0u32;
    while let Some(block) = blocks.next() {
        let length = u16::try_from(block.len()).map_err(io::Error::other)?;
        let [len_lo, len_hi] = length.to_le_bytes();
        let [nlen_lo, nlen_hi] = (!length).to_le_bytes();
        out.write_all(&[
            u8::from(blocks.peek().is_none()),
            len_lo,
            len_hi,
            nlen_lo,
            nlen_hi,
        ])?;
        out.write_all(block)?;
        (first, second) = adler32_update(first, second, block);
    }
    out.write_all(&((second << 16) | first).to_be_bytes())
}

#[doc(hidden)]
pub fn write_stored_zlib_with_buf(
    out: &mut impl Write,
    header: &[u8],
    body: &[u8],
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    let encoded_len = stored_zlib_encoded_len(header.len(), body.len());
    if encoded_len <= ZLIB_BUFFER_CAP {
        scratch.clear();
        if scratch.capacity() < encoded_len {
            scratch.reserve(encoded_len.saturating_sub(scratch.len()));
        }
        write_stored_zlib_unbuffered(scratch, header, body)?;
        return out.write_all(scratch);
    }
    let mut writer = BufWriter::with_capacity(ZLIB_BUFFER_CAP, out);
    write_stored_zlib_unbuffered(&mut writer, header, body)?;
    writer.flush()
}

pub(super) fn read_stored_zlib(path: &Path) -> io::Result<(GitObjectType, Vec<u8>)> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut zlib_header = [0u8; 2];
    reader.read_exact(&mut zlib_header)?;
    if zlib_header != [0x78, 0x01] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected stored zlib header",
        ));
    }
    let mut raw = Vec::new();
    let mut first = 1u32;
    let mut second = 0u32;
    loop {
        let mut block_header = [0u8; 5];
        reader.read_exact(&mut block_header)?;
        let [bfinal, len_lo, len_hi, nlen_lo, nlen_hi] = block_header;
        if bfinal > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stored deflate block header",
            ));
        }
        let len = u16::from_le_bytes([len_lo, len_hi]);
        let nlen = u16::from_le_bytes([nlen_lo, nlen_hi]);
        if nlen != !len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt stored deflate block length",
            ));
        }
        let start = raw.len();
        let new_len = start.saturating_add(usize::from(len));
        raw.resize(new_len, 0);
        if let Some(slice) = raw.get_mut(start..new_len) {
            reader.read_exact(slice)?;
            (first, second) = adler32_update(first, second, slice);
        }
        if bfinal == 1 {
            break;
        }
    }
    let mut trailer = [0u8; 4];
    reader.read_exact(&mut trailer)?;
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored zlib adler32 mismatch",
        ));
    }
    let nul = raw
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing git object header"))?;
    let header_bytes = raw
        .get(..nul)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing git object header"))?;
    let (ty_bytes, size_bytes) = split_field(header_bytes, b' ')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed git object header"))?;
    let ty = match ty_bytes {
        b"blob" => GitObjectType::Blob,
        b"tree" => GitObjectType::Tree,
        b"commit" => GitObjectType::Commit,
        b"tag" => GitObjectType::Tag,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown git object type",
            ));
        }
    };
    let expected_size = std::str::from_utf8(size_bytes)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid git object size"))?;
    let body_start = nul.saturating_add(1);
    let body = raw.split_off(body_start);
    if body.len() != expected_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git object size mismatch",
        ));
    }
    Ok((ty, body))
}
