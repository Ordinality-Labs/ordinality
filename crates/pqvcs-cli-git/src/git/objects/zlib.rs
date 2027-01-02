//! Pure-Rust zlib/DEFLATE encoding, decoding, and chunked Adler-32 helpers for loose Git objects.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

use pqvcs_kernel::git::GitObjectType;

use super::{split_field, CAT_FILE_OBJECT_LIMIT};

/// Maximum encoded size written through the reusable in-memory scratch buffer
/// before streaming through a `BufWriter` of the same capacity.
#[doc(hidden)]
pub const ZLIB_BUFFER_CAP: usize = 64 * 1024;

/// Maximum compressed loose-object file size decoded in-process before falling
/// back to `git cat-file --batch`.
#[doc(hidden)]
pub const MAX_LOOSE_INFLATE_COMPRESSED_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum uncompressed loose-object size decoded in-process before falling
/// back to `git cat-file --batch`. Always bounded by [`CAT_FILE_OBJECT_LIMIT`].
pub(super) const MAX_LOOSE_INFLATE_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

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

/// Streaming stored-zlib writer that emits a zlib header, 65,535-byte stored
/// DEFLATE blocks, and an incremental Adler-32 trailer through a 64 KiB
/// [`BufWriter`].
#[derive(Debug)]
#[doc(hidden)]
pub struct StoredZlibWriter<W: Write> {
    writer: BufWriter<W>,
    pending: Vec<u8>,
    first: u32,
    second: u32,
}

impl<W: Write> StoredZlibWriter<W> {
    /// Starts a stored-zlib stream on `out`, writing the zlib header and
    /// queuing the Git object header bytes.
    pub fn new(out: W, header: &[u8]) -> io::Result<Self> {
        let mut writer = BufWriter::with_capacity(ZLIB_BUFFER_CAP, out);
        writer.write_all(&[0x78, 0x01])?;
        let mut stream = Self {
            writer,
            pending: Vec::new(),
            first: 1,
            second: 0,
        };
        stream.write_all(header)?;
        Ok(stream)
    }

    fn write_block(&mut self, block: &[u8], is_final: bool) -> io::Result<()> {
        let length = u16::try_from(block.len()).map_err(io::Error::other)?;
        let [len_lo, len_hi] = length.to_le_bytes();
        let [nlen_lo, nlen_hi] = (!length).to_le_bytes();
        self.writer
            .write_all(&[u8::from(is_final), len_lo, len_hi, nlen_lo, nlen_hi])?;
        self.writer.write_all(block)?;
        (self.first, self.second) = adler32_update(self.first, self.second, block);
        Ok(())
    }

    /// Emits the final stored DEFLATE block and Adler-32 trailer, flushes the
    /// internal [`BufWriter`], and returns the underlying writer.
    pub fn finish(mut self) -> io::Result<W> {
        let pending = std::mem::take(&mut self.pending);
        self.write_block(&pending, true)?;
        self.writer
            .write_all(&((self.second << 16) | self.first).to_be_bytes())?;
        self.writer
            .into_inner()
            .map_err(io::IntoInnerError::into_error)
    }
}

impl<W: Write> Write for StoredZlibWriter<W> {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let written = buf.len();
        let max_block = usize::from(u16::MAX);
        while !buf.is_empty() {
            if self.pending.len() == max_block {
                let pending = std::mem::take(&mut self.pending);
                self.write_block(&pending, false)?;
                self.pending = pending;
                self.pending.clear();
            }
            if self.pending.is_empty() && buf.len() > max_block {
                let Some((block, rest)) = buf.split_at_checked(max_block) else {
                    break;
                };
                self.write_block(block, false)?;
                buf = rest;
                continue;
            }
            let space = max_block.saturating_sub(self.pending.len());
            let take = buf.len().min(space);
            let Some((head, rest)) = buf.split_at_checked(take) else {
                break;
            };
            self.pending.extend_from_slice(head);
            buf = rest;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

mod inflate;

use inflate::{inflate_deflate, validate_zlib_header, BitReader};

/// Inflates up to `max_out` prefix bytes of a zlib stream without verifying the
/// trailing Adler-32 checksum. Used for peeking loose commit/tag headers.
pub(crate) fn inflate_zlib_prefix(compressed: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let body = validate_zlib_header(compressed)?;
    let mut reader = BitReader::new(body);
    let mut out = Vec::with_capacity(max_out);
    inflate_deflate(&mut reader, &mut out, max_out, true)?;
    Some(out)
}

/// Reads and validates only the `<type> <size>\0` header of a loose Git object
/// without inflating its full body.
#[doc(hidden)]
pub fn read_loose_header(path: &Path) -> io::Result<GitObjectType> {
    const MAX_HEADER_COMPRESSED_BYTES: u64 = 1024;
    const MAX_HEADER_UNCOMPRESSED_BYTES: usize = 64;

    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "loose object path is not a regular file",
        ));
    }
    let mut compressed = Vec::with_capacity(
        usize::try_from(meta.len().min(MAX_HEADER_COMPRESSED_BYTES)).unwrap_or(0),
    );
    file.take(MAX_HEADER_COMPRESSED_BYTES)
        .read_to_end(&mut compressed)?;
    let prefix = inflate_zlib_prefix(&compressed, MAX_HEADER_UNCOMPRESSED_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid loose zlib header"))?;
    let nul = prefix
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing git object header"))?;
    let header_bytes = prefix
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
    if size_bytes.is_empty() || !size_bytes.iter().all(u8::is_ascii_digit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid git object size",
        ));
    }
    let expected_size = std::str::from_utf8(size_bytes)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid git object size"))?;
    if expected_size > CAT_FILE_OBJECT_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized git object",
        ));
    }
    Ok(ty)
}

enum StoredFastPath {
    Decoded(Vec<u8>),
    NotPureStored,
    Invalid,
}

fn try_decode_stored_zlib_slice(compressed: &[u8], max_out: usize) -> StoredFastPath {
    if !compressed.starts_with(&[0x78, 0x01]) {
        return StoredFastPath::NotPureStored;
    }
    let mut pos = 2usize;
    let mut raw = Vec::with_capacity(compressed.len().saturating_sub(6).min(max_out));
    let mut first = 1u32;
    let mut second = 0u32;
    loop {
        let Some(header) = compressed.get(pos..pos.saturating_add(5)) else {
            return StoredFastPath::Invalid;
        };
        let [bfinal, len_lo, len_hi, nlen_lo, nlen_hi] = match header {
            [a, b, c, d, e] => [*a, *b, *c, *d, *e],
            _ => return StoredFastPath::Invalid,
        };
        if bfinal > 1 {
            return StoredFastPath::NotPureStored;
        }
        let len = u16::from_le_bytes([len_lo, len_hi]);
        let nlen = u16::from_le_bytes([nlen_lo, nlen_hi]);
        if nlen != !len {
            return StoredFastPath::Invalid;
        }
        let block_len = usize::from(len);
        let Some(data_start) = pos.checked_add(5) else {
            return StoredFastPath::Invalid;
        };
        let Some(data_end) = data_start.checked_add(block_len) else {
            return StoredFastPath::Invalid;
        };
        if raw.len().checked_add(block_len).is_none_or(|n| n > max_out) {
            return StoredFastPath::Invalid;
        }
        let Some(block) = compressed.get(data_start..data_end) else {
            return StoredFastPath::Invalid;
        };
        raw.extend_from_slice(block);
        (first, second) = adler32_update(first, second, block);
        pos = data_end;
        if bfinal == 1 {
            break;
        }
    }
    let Some(trailer_end) = pos.checked_add(4) else {
        return StoredFastPath::Invalid;
    };
    if trailer_end != compressed.len() {
        return StoredFastPath::Invalid;
    }
    let Some(trailer) = compressed.get(pos..trailer_end) else {
        return StoredFastPath::Invalid;
    };
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return StoredFastPath::Invalid;
    }
    StoredFastPath::Decoded(raw)
}

fn inflate_zlib_full(compressed: &[u8], max_out: usize) -> io::Result<Vec<u8>> {
    match try_decode_stored_zlib_slice(compressed, max_out) {
        StoredFastPath::Decoded(raw) => return Ok(raw),
        StoredFastPath::Invalid => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stored zlib stream",
            ));
        }
        StoredFastPath::NotPureStored => {}
    }

    let body = validate_zlib_header(compressed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid zlib header"))?;
    let mut reader = BitReader::new(body);
    let mut out = Vec::with_capacity(compressed.len().min(max_out));
    inflate_deflate(&mut reader, &mut out, max_out, false)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid deflate stream"))?;
    reader.align_byte();
    let trailer = reader
        .read_slice(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing zlib adler32"))?;
    if !reader.is_at_end() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes after zlib stream",
        ));
    }
    let (first, second) = adler32_update(1, 0, &out);
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib adler32 mismatch",
        ));
    }
    Ok(out)
}

/// Inflates a zlib stream embedded inside a larger buffer (such as a Git
/// packfile entry), allowing trailing bytes after the 4-byte Adler-32 trailer.
///
/// Returns `ErrorKind::UnexpectedEof` if `compressed` ended before the stream
/// and its Adler-32 trailer completed, allowing callers to read more bytes and
/// retry.
pub(super) fn inflate_zlib_embedded(
    compressed: &[u8],
    expected_out: usize,
    max_out: usize,
) -> io::Result<Vec<u8>> {
    if expected_out > max_out {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib expected output exceeds limit",
        ));
    }
    if compressed.len() < 6 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated zlib stream",
        ));
    }
    let body = validate_zlib_header(compressed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid zlib header"))?;
    let mut reader = BitReader::new(body);
    let mut out = Vec::with_capacity(expected_out);
    if inflate_deflate(&mut reader, &mut out, expected_out, false).is_none() {
        if reader.eof {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated deflate stream",
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid deflate stream",
        ));
    }
    reader.align_byte();
    let Some(trailer) = reader.read_slice(4) else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated zlib adler32",
        ));
    };
    if out.len() != expected_out {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib output size mismatch",
        ));
    }
    let (first, second) = adler32_update(1, 0, &out);
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib adler32 mismatch",
        ));
    }
    Ok(out)
}

fn parse_loose_git_object(mut raw: Vec<u8>) -> io::Result<(GitObjectType, Vec<u8>)> {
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
    if size_bytes.is_empty() || !size_bytes.iter().all(u8::is_ascii_digit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid git object size",
        ));
    }
    let expected_size_u64 = std::str::from_utf8(size_bytes)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid git object size"))?;
    if expected_size_u64 > CAT_FILE_OBJECT_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized git object",
        ));
    }
    let expected_size = usize::try_from(expected_size_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid git object size"))?;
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

#[doc(hidden)]
pub fn decode_loose_zlib_bytes(
    compressed: &[u8],
    max_uncompressed: usize,
) -> io::Result<(GitObjectType, Vec<u8>)> {
    let raw = inflate_zlib_full(compressed, max_uncompressed)?;
    parse_loose_git_object(raw)
}

#[cfg(debug_assertions)]
std::thread_local! {
    static LOOSE_OBJECT_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Resets and returns the number of loose-object `File::open` calls attempted
/// by [`read_loose_zlib_with_limits`] on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_loose_object_opens() -> usize {
    LOOSE_OBJECT_OPENS.with(|count| count.replace(0))
}

#[doc(hidden)]
pub fn read_loose_zlib_with_limits(
    path: &Path,
    max_compressed: u64,
    max_uncompressed: usize,
) -> io::Result<(GitObjectType, Vec<u8>)> {
    #[cfg(debug_assertions)]
    LOOSE_OBJECT_OPENS.with(|count| count.set(count.get().saturating_add(1)));
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max_compressed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "loose object exceeds in-process inflate limit",
        ));
    }
    let mut compressed = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_compressed.saturating_add(1))
        .read_to_end(&mut compressed)?;
    if u64::try_from(compressed.len()).unwrap_or(u64::MAX) > max_compressed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "loose object exceeds in-process inflate limit",
        ));
    }
    decode_loose_zlib_bytes(&compressed, max_uncompressed)
}

#[doc(hidden)]
pub fn read_loose_zlib(path: &Path) -> io::Result<(GitObjectType, Vec<u8>)> {
    read_loose_zlib_with_limits(
        path,
        MAX_LOOSE_INFLATE_COMPRESSED_BYTES,
        MAX_LOOSE_INFLATE_UNCOMPRESSED_BYTES,
    )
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
    let max_raw = usize::try_from(CAT_FILE_OBJECT_LIMIT)
        .unwrap_or(usize::MAX)
        .saturating_add(64);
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
        let Some(new_len) = start.checked_add(usize::from(len)) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized stored deflate object",
            ));
        };
        if new_len > max_raw {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized stored deflate object",
            ));
        }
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
    let mut extra = [0u8; 1];
    if reader.read(&mut extra)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes after stored zlib stream",
        ));
    }
    parse_loose_git_object(raw)
}
