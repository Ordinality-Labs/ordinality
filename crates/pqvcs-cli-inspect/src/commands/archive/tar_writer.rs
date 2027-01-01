//! Streaming deterministic POSIX PAX/USTAR `.tar` archive writer.

use std::io::{self, Write};

use pqvcs_kernel::chunk::FileReader;

use crate::error::CliError;

const BLOCK_SIZE: usize = 512;
const MAX_USTAR_OCTAL_11: u64 = 0o777_7777_7777;
const MAX_USTAR_NAME: usize = 100;
const MAX_USTAR_LINKNAME: usize = 100;

/// Streaming deterministic POSIX PAX/USTAR writer.
#[derive(Debug)]
pub(super) struct TarWriter<W: Write> {
    inner: W,
    mtime_secs: u64,
}

impl<W: Write> TarWriter<W> {
    /// Creates a new tar writer with a fixed modification timestamp.
    pub(super) fn new(inner: W, mtime_secs: u64) -> Self {
        Self { inner, mtime_secs }
    }

    /// Streams a regular or executable file from `reader`.
    pub(super) fn write_file(
        &mut self,
        path: &[u8],
        mode: u32,
        reader: &mut FileReader<'_>,
    ) -> Result<(), CliError> {
        let size = reader.total_length();
        self.write_entry_header(path, mode, size, b'0', None)
            .map_err(|e| CliError::io(std::path::PathBuf::from("archive"), e))?;
        let mut written = 0u64;
        while let Some(chunk) = reader.next_chunk()? {
            self.inner
                .write_all(chunk)
                .map_err(|e| CliError::io(std::path::PathBuf::from("archive"), e))?;
            written = written.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        }
        if written != size {
            return Err(CliError::InvalidUsage(format!(
                "archive stream length mismatch: expected {size} bytes, wrote {written}"
            )));
        }
        self.write_padding(size)
            .map_err(|e| CliError::io(std::path::PathBuf::from("archive"), e))?;
        Ok(())
    }

    /// Writes a symbolic link entry.
    pub(super) fn write_symlink(&mut self, path: &[u8], target: &[u8]) -> io::Result<()> {
        self.write_entry_header(path, 0o777, 0, b'2', Some(target))
    }

    /// Writes an empty directory entry (used for directories and submodule placeholders).
    pub(super) fn write_directory(&mut self, path: &[u8]) -> io::Result<()> {
        let mut dir_path = path.to_vec();
        if !dir_path.ends_with(b"/") {
            dir_path.push(b'/');
        }
        self.write_entry_header(&dir_path, 0o755, 0, b'5', None)
    }

    /// Writes the two trailing 512-byte zero blocks and flushes the inner writer.
    pub(super) fn finish(mut self) -> io::Result<W> {
        let zeros = [0u8; BLOCK_SIZE];
        self.inner.write_all(&zeros)?;
        self.inner.write_all(&zeros)?;
        self.inner.flush()?;
        Ok(self.inner)
    }

    fn write_entry_header(
        &mut self,
        path: &[u8],
        mode: u32,
        size: u64,
        typeflag: u8,
        linkname: Option<&[u8]>,
    ) -> io::Result<()> {
        let mut pax_records = Vec::new();
        let needs_pax_path = path.len() > MAX_USTAR_NAME || !path.is_ascii();
        if needs_pax_path {
            append_pax_record(&mut pax_records, b"path", path);
        }
        if let Some(target) = linkname
            && (target.len() > MAX_USTAR_LINKNAME || !target.is_ascii())
        {
            append_pax_record(&mut pax_records, b"linkpath", target);
        }
        if size > MAX_USTAR_OCTAL_11 {
            let size_str = size.to_string();
            append_pax_record(&mut pax_records, b"size", size_str.as_bytes());
        }
        if self.mtime_secs > MAX_USTAR_OCTAL_11 {
            let mtime_str = self.mtime_secs.to_string();
            append_pax_record(&mut pax_records, b"mtime", mtime_str.as_bytes());
        }

        if !pax_records.is_empty() {
            let mut pax_name = b"PaxHeaders.0/".to_vec();
            let max_suffix = MAX_USTAR_NAME.saturating_sub(pax_name.len());
            let suffix_len = path.len().min(max_suffix);
            if let Some(slice) = path.get(..suffix_len) {
                pax_name.extend_from_slice(slice);
            }
            let pax_size = u64::try_from(pax_records.len()).unwrap_or(u64::MAX);
            let pax_header = build_ustar_header(
                &pax_name,
                0o644,
                pax_size,
                self.mtime_secs.min(MAX_USTAR_OCTAL_11),
                b'x',
                None,
            );
            self.inner.write_all(&pax_header)?;
            self.inner.write_all(&pax_records)?;
            self.write_padding(pax_size)?;
        }

        let ustar_size = if size > MAX_USTAR_OCTAL_11 { 0 } else { size };
        let ustar_mtime = self.mtime_secs.min(MAX_USTAR_OCTAL_11);
        let header = build_ustar_header(path, mode, ustar_size, ustar_mtime, typeflag, linkname);
        self.inner.write_all(&header)
    }

    fn write_padding(&mut self, data_len: u64) -> io::Result<()> {
        let rem = usize::try_from(data_len & ((BLOCK_SIZE as u64).wrapping_sub(1))).unwrap_or(0);
        if rem > 0 {
            let pad = BLOCK_SIZE.saturating_sub(rem);
            let zeros = [0u8; BLOCK_SIZE];
            if let Some(slice) = zeros.get(..pad) {
                self.inner.write_all(slice)?;
            }
        }
        Ok(())
    }
}

fn append_pax_record(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    // Format: "<len> <key>=<value>\n" where <len> includes its own decimal digits.
    let body_len = 1usize // space
        .saturating_add(key.len())
        .saturating_add(1) // '='
        .saturating_add(value.len())
        .saturating_add(1); // '\n'
    let mut digits = 1usize;
    loop {
        let total = body_len.saturating_add(digits);
        let total_str = total.to_string();
        if total_str.len() == digits {
            out.extend_from_slice(total_str.as_bytes());
            out.push(b' ');
            out.extend_from_slice(key);
            out.push(b'=');
            out.extend_from_slice(value);
            out.push(b'\n');
            break;
        }
        digits = total_str.len();
    }
}

fn build_ustar_header(
    path: &[u8],
    mode: u32,
    size: u64,
    mtime_secs: u64,
    typeflag: u8,
    linkname: Option<&[u8]>,
) -> [u8; BLOCK_SIZE] {
    let mut h = [0u8; BLOCK_SIZE];

    // name (0..100)
    copy_truncated(&mut h, 0, MAX_USTAR_NAME, path);
    // mode (100..108)
    write_octal(&mut h, 100, 8, u64::from(mode));
    // uid (108..116) = 0
    write_octal(&mut h, 108, 8, 0);
    // gid (116..124) = 0
    write_octal(&mut h, 116, 8, 0);
    // size (124..136)
    write_octal(&mut h, 124, 12, size);
    // mtime (136..148)
    write_octal(&mut h, 136, 12, mtime_secs);
    // chksum placeholder (148..156): 8 spaces
    if let Some(slot) = h.get_mut(148..156) {
        slot.fill(b' ');
    }
    // typeflag (156)
    if let Some(slot) = h.get_mut(156) {
        *slot = typeflag;
    }
    // linkname (157..257)
    if let Some(target) = linkname {
        copy_truncated(&mut h, 157, MAX_USTAR_LINKNAME, target);
    }
    // magic (257..263) = "ustar\0"
    copy_truncated(&mut h, 257, 6, b"ustar\0");
    // version (263..265) = "00"
    copy_truncated(&mut h, 263, 2, b"00");
    // uname (265..297) and gname (297..329) stay empty (all zeroes)
    // devmajor (329..337) = 0, devminor (337..345) = 0
    write_octal(&mut h, 329, 8, 0);
    write_octal(&mut h, 337, 8, 0);

    // Compute unsigned byte checksum.
    let mut sum = 0u64;
    for &b in &h {
        sum = sum.saturating_add(u64::from(b));
    }
    let formatted = format!("{sum:06o}\0 ");
    copy_truncated(&mut h, 148, 8, formatted.as_bytes());
    h
}

fn copy_truncated(dst: &mut [u8], start: usize, max_len: usize, src: &[u8]) {
    let take = src.len().min(max_len);
    let end = start.saturating_add(take);
    if let (Some(target), Some(source)) = (dst.get_mut(start..end), src.get(..take)) {
        target.copy_from_slice(source);
    }
}

fn write_octal(dst: &mut [u8], start: usize, width: usize, value: u64) {
    let digits = width.saturating_sub(1);
    let formatted = format!("{value:0digits$o}\0");
    copy_truncated(dst, start, width, formatted.as_bytes());
}
