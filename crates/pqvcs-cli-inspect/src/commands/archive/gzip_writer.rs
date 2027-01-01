//! Streaming deterministic RFC 1952 gzip writer.

use std::io::{self, Write};

use super::crc32::Crc32;
use super::deflate::DeflateWriter;

/// Streaming deterministic gzip writer with fixed OS (`3` = Unix) and revision `mtime`.
#[derive(Debug)]
pub(super) struct GzipWriter<W: Write> {
    deflate: DeflateWriter<W>,
    crc: Crc32,
    isize_mod: u32,
}

impl<W: Write> GzipWriter<W> {
    /// Writes the 10-byte RFC 1952 header immediately and returns a streaming writer.
    pub(super) fn new(mut inner: W, mtime_secs: u64) -> io::Result<Self> {
        let mtime_u32 = u32::try_from(mtime_secs).unwrap_or(u32::MAX);
        let [m0, m1, m2, m3] = mtime_u32.to_le_bytes();
        let header = [
            0x1F, 0x8B, 0x08, // DEFLATE
            0x00, // FLG: none
            m0, m1, m2, m3, 0x00, // XFL
            0x03, // OS: Unix (fixed for cross-platform determinism)
        ];
        inner.write_all(&header)?;
        Ok(Self {
            deflate: DeflateWriter::new(inner),
            crc: Crc32::new(),
            isize_mod: 0,
        })
    }

    /// Finishes the DEFLATE stream and writes the 8-byte RFC 1952 trailer.
    pub(super) fn finish(self) -> io::Result<W> {
        let (mut inner, _compressed_bytes) = self.deflate.finish()?;
        let crc = self.crc.finalize();
        inner.write_all(&crc.to_le_bytes())?;
        inner.write_all(&self.isize_mod.to_le_bytes())?;
        inner.flush()?;
        Ok(inner)
    }
}

impl<W: Write> Write for GzipWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.deflate.write_all(buf)?;
        self.crc.update(buf);
        let len_u32 = (buf.len() & 0xFFFF_FFFF) as u32;
        self.isize_mod = self.isize_mod.wrapping_add(len_u32);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.deflate.flush()
    }
}
