//! Streaming deterministic `.zip` archive writer.
//!
//! Uses UTF-8 filename flag (`0x0800`), Unix permissions in `external_attr`
//! (`version_made_by = (3 << 8) | 20`), fixed UTC DOS timestamps, STORE (`0`)
//! for directories/submodules/symlinks, and DEFLATE (`8`) with standard PKWARE
//! data descriptors (`0x0008`) for streamed files so the writer works on both
//! files and non-seekable stdout streams.

use std::io::{self, Write};

use pqvcs_kernel::chunk::FileReader;

use super::crc32::Crc32;
use super::deflate::DeflateWriter;
use crate::error::CliError;

const SIG_LOCAL_HEADER: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const SIG_DATA_DESC: [u8; 4] = [0x50, 0x4B, 0x07, 0x08];
const SIG_CENTRAL_DIR: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const SIG_EOCD: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];

const VERSION_MADE_BY_UNIX: u16 = (3u16 << 8) | 20u16;
const VERSION_NEEDED: u16 = 20u16;
const FLAG_UTF8: u16 = 1u16 << 11;
const FLAG_DATA_DESC: u16 = 1u16 << 3;
const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

#[derive(Debug)]
struct CentralDirEntry {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    external_attr: u32,
    local_header_offset: u32,
}

/// Streaming deterministic ZIP writer.
#[derive(Debug)]
pub(super) struct ZipWriter<W: Write> {
    inner: W,
    offset: u64,
    dos_time: u16,
    dos_date: u16,
    entries: Vec<CentralDirEntry>,
}

impl<W: Write> ZipWriter<W> {
    /// Creates a new ZIP writer with a fixed UTC timestamp derived from `mtime_secs`.
    pub(super) fn new(inner: W, mtime_secs: u64) -> Self {
        let (dos_time, dos_date) = unix_secs_to_dos(mtime_secs);
        Self {
            inner,
            offset: 0,
            dos_time,
            dos_date,
            entries: Vec::new(),
        }
    }

    /// Streams a regular or executable file from `reader` using DEFLATE + data descriptor.
    pub(super) fn write_file(
        &mut self,
        path: &[u8],
        executable: bool,
        reader: &mut FileReader<'_>,
    ) -> Result<(), CliError> {
        let local_header_offset = checked_u32(self.offset, "ZIP archive exceeds 4 GiB limit")?;
        let name_len = checked_u16(path.len(), "ZIP entry path exceeds 65535 bytes")?;
        let flags = FLAG_UTF8 | FLAG_DATA_DESC;

        self.write_local_header(name_len, path, flags, METHOD_DEFLATE, 0, 0, 0)?;

        let mut crc = Crc32::new();
        let mut uncomp_bytes = 0u64;
        let mut deflater = DeflateWriter::new(&mut self.inner);
        while let Some(chunk) = reader.next_chunk()? {
            deflater
                .write_all(chunk)
                .map_err(|e| CliError::io(std::path::PathBuf::from("archive"), e))?;
            crc.update(chunk);
            uncomp_bytes =
                uncomp_bytes.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        }
        let (_inner, comp_bytes) = deflater
            .finish()
            .map_err(|e| CliError::io(std::path::PathBuf::from("archive"), e))?;
        self.offset = self.offset.saturating_add(comp_bytes);

        let crc32 = crc.finalize();
        let compressed_size = checked_u32(comp_bytes, "ZIP compressed entry exceeds 4 GiB limit")?;
        let uncompressed_size =
            checked_u32(uncomp_bytes, "ZIP uncompressed entry exceeds 4 GiB limit")?;

        let mut desc = [0u8; 16];
        write_slice(&mut desc, 0, &SIG_DATA_DESC);
        write_slice(&mut desc, 4, &crc32.to_le_bytes());
        write_slice(&mut desc, 8, &compressed_size.to_le_bytes());
        write_slice(&mut desc, 12, &uncompressed_size.to_le_bytes());
        self.write_all_counted(&desc)?;

        let unix_mode: u32 = if executable { 0o100_755 } else { 0o100_644 };
        self.entries.push(CentralDirEntry {
            name: path.to_vec(),
            flags,
            method: METHOD_DEFLATE,
            crc32,
            compressed_size,
            uncompressed_size,
            external_attr: unix_mode << 16,
            local_header_offset,
        });
        Ok(())
    }

    /// Writes a symbolic link entry using STORE (`0`) and Unix symlink mode (`0o120777`).
    pub(super) fn write_symlink(&mut self, path: &[u8], target: &[u8]) -> Result<(), CliError> {
        let local_header_offset = checked_u32(self.offset, "ZIP archive exceeds 4 GiB limit")?;
        let name_len = checked_u16(path.len(), "ZIP entry path exceeds 65535 bytes")?;
        let size = checked_u32(
            u64::try_from(target.len()).unwrap_or(u64::MAX),
            "ZIP symlink target exceeds 4 GiB limit",
        )?;
        let mut crc = Crc32::new();
        crc.update(target);
        let crc32 = crc.finalize();

        self.write_local_header(name_len, path, FLAG_UTF8, METHOD_STORE, crc32, size, size)?;
        self.write_all_counted(target)?;

        self.entries.push(CentralDirEntry {
            name: path.to_vec(),
            flags: FLAG_UTF8,
            method: METHOD_STORE,
            crc32,
            compressed_size: size,
            uncompressed_size: size,
            external_attr: 0o120_777u32 << 16,
            local_header_offset,
        });
        Ok(())
    }

    /// Writes an empty directory entry (used for directories and submodule placeholders).
    pub(super) fn write_directory(&mut self, path: &[u8]) -> Result<(), CliError> {
        let mut dir_path = path.to_vec();
        if !dir_path.ends_with(b"/") {
            dir_path.push(b'/');
        }
        let local_header_offset = checked_u32(self.offset, "ZIP archive exceeds 4 GiB limit")?;
        let name_len = checked_u16(dir_path.len(), "ZIP entry path exceeds 65535 bytes")?;

        self.write_local_header(name_len, &dir_path, FLAG_UTF8, METHOD_STORE, 0, 0, 0)?;

        self.entries.push(CentralDirEntry {
            name: dir_path,
            flags: FLAG_UTF8,
            method: METHOD_STORE,
            crc32: 0,
            compressed_size: 0,
            uncompressed_size: 0,
            external_attr: (0o040_755u32 << 16) | 0x10,
            local_header_offset,
        });
        Ok(())
    }

    /// Writes the Central Directory and End of Central Directory record.
    pub(super) fn finish(mut self) -> Result<W, CliError> {
        let cd_offset = checked_u32(self.offset, "ZIP archive exceeds 4 GiB limit")?;
        let entry_count = checked_u16(self.entries.len(), "ZIP archive exceeds 65535 entries")?;
        let cd_start = self.offset;

        let entries = std::mem::take(&mut self.entries);
        for entry in &entries {
            let name_len = checked_u16(entry.name.len(), "ZIP entry path exceeds 65535 bytes")?;
            let mut hdr = [0u8; 46];
            write_slice(&mut hdr, 0, &SIG_CENTRAL_DIR);
            write_slice(&mut hdr, 4, &VERSION_MADE_BY_UNIX.to_le_bytes());
            write_slice(&mut hdr, 6, &VERSION_NEEDED.to_le_bytes());
            write_slice(&mut hdr, 8, &entry.flags.to_le_bytes());
            write_slice(&mut hdr, 10, &entry.method.to_le_bytes());
            write_slice(&mut hdr, 12, &self.dos_time.to_le_bytes());
            write_slice(&mut hdr, 14, &self.dos_date.to_le_bytes());
            write_slice(&mut hdr, 16, &entry.crc32.to_le_bytes());
            write_slice(&mut hdr, 20, &entry.compressed_size.to_le_bytes());
            write_slice(&mut hdr, 24, &entry.uncompressed_size.to_le_bytes());
            write_slice(&mut hdr, 28, &name_len.to_le_bytes());
            // extra_len (30..32), comment_len (32..34), disk_start (34..36), internal_attr (36..38) = 0
            write_slice(&mut hdr, 38, &entry.external_attr.to_le_bytes());
            write_slice(&mut hdr, 42, &entry.local_header_offset.to_le_bytes());
            self.write_all_counted(&hdr)?;
            self.write_all_counted(&entry.name)?;
        }

        let cd_size = checked_u32(
            self.offset.saturating_sub(cd_start),
            "ZIP central directory exceeds 4 GiB limit",
        )?;

        let mut eocd = [0u8; 22];
        write_slice(&mut eocd, 0, &SIG_EOCD);
        // disk_num (4..6) = 0, cd_disk (6..8) = 0
        write_slice(&mut eocd, 8, &entry_count.to_le_bytes());
        write_slice(&mut eocd, 10, &entry_count.to_le_bytes());
        write_slice(&mut eocd, 12, &cd_size.to_le_bytes());
        write_slice(&mut eocd, 16, &cd_offset.to_le_bytes());
        // comment_len (20..22) = 0
        self.write_all_counted(&eocd)?;

        self.inner
            .flush()
            .map_err(|e| CliError::io(std::path::PathBuf::from("archive"), e))?;
        Ok(self.inner)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_local_header(
        &mut self,
        name_len: u16,
        name: &[u8],
        flags: u16,
        method: u16,
        crc32: u32,
        compressed_size: u32,
        uncompressed_size: u32,
    ) -> Result<(), CliError> {
        let mut hdr = [0u8; 30];
        write_slice(&mut hdr, 0, &SIG_LOCAL_HEADER);
        write_slice(&mut hdr, 4, &VERSION_NEEDED.to_le_bytes());
        write_slice(&mut hdr, 6, &flags.to_le_bytes());
        write_slice(&mut hdr, 8, &method.to_le_bytes());
        write_slice(&mut hdr, 10, &self.dos_time.to_le_bytes());
        write_slice(&mut hdr, 12, &self.dos_date.to_le_bytes());
        write_slice(&mut hdr, 14, &crc32.to_le_bytes());
        write_slice(&mut hdr, 18, &compressed_size.to_le_bytes());
        write_slice(&mut hdr, 22, &uncompressed_size.to_le_bytes());
        write_slice(&mut hdr, 26, &name_len.to_le_bytes());
        // extra_len (28..30) = 0
        self.write_all_counted(&hdr)?;
        self.write_all_counted(name)
    }

    fn write_all_counted(&mut self, data: &[u8]) -> Result<(), CliError> {
        self.inner
            .write_all(data)
            .map_err(|e| CliError::io(std::path::PathBuf::from("archive"), e))?;
        self.offset = self
            .offset
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        Ok(())
    }
}

fn write_slice(dst: &mut [u8], start: usize, src: &[u8]) {
    let end = start.saturating_add(src.len());
    if let Some(slot) = dst.get_mut(start..end) {
        slot.copy_from_slice(src);
    }
}

fn checked_u16(val: usize, msg: &'static str) -> Result<u16, CliError> {
    u16::try_from(val).map_err(|_| CliError::InvalidUsage(msg.to_owned()))
}

fn checked_u32(val: u64, msg: &'static str) -> Result<u32, CliError> {
    u32::try_from(val).map_err(|_| CliError::InvalidUsage(msg.to_owned()))
}

/// Converts Unix seconds (UTC) into MS-DOS `(time, date)` clamped to 1980..=2107.
pub(super) fn unix_secs_to_dos(secs: u64) -> (u16, u16) {
    // 1980-01-01T00:00:00Z = 315_532_800
    const DOS_EPOCH: u64 = 315_532_800;
    if secs < DOS_EPOCH {
        // 1980-01-01 00:00:00
        return (0, (1u16 << 5) | 1u16);
    }
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let hour = u16::try_from(sod / 3_600).unwrap_or(0);
    let minute = u16::try_from((sod % 3_600) / 60).unwrap_or(0);
    let second = u16::try_from(sod % 60).unwrap_or(0);

    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (doy.saturating_mul(5).saturating_add(2)) / 153;
    let day = doy
        .saturating_sub((mp.saturating_mul(153).saturating_add(2)) / 5)
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if month <= 2 { y.saturating_add(1) } else { y };

    let dos_year = if year < 1980 {
        0u16
    } else if year > 2107 {
        127u16
    } else {
        u16::try_from(year.saturating_sub(1980)).unwrap_or(127)
    };
    let dos_month = u16::try_from(month).unwrap_or(1);
    let dos_day = u16::try_from(day).unwrap_or(1);
    let dos_time = (hour << 11) | (minute << 5) | (second >> 1);
    let dos_date = (dos_year << 9) | (dos_month << 5) | dos_day;
    (dos_time, dos_date)
}

#[allow(dead_code)]
fn _assert_io_error_unused(_: io::Error) {}
