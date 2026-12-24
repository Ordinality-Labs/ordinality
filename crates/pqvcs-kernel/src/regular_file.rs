//! Safe regular-file open and bounded-read helpers that avoid blocking on
//! Unix FIFOs, optionally refuse symlinks/reparse points/non-regular files,
//! and cap memory use.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::Path;

/// Outcome of reading a regular file up to a maximum byte limit.
#[derive(Debug, PartialEq, Eq)]
pub enum BoundedFile {
    /// Regular file contents within the configured byte limit.
    Bytes(Vec<u8>),
    /// The path does not exist.
    NotFound,
    /// The path is a symlink (when symlinks are disallowed), reparse point, or
    /// non-regular file such as a FIFO, device, socket, or directory.
    NotRegular,
    /// The regular file exceeds the configured byte limit.
    TooLarge,
}

/// Opens `path` read-only without blocking on Unix FIFOs, following symlinks.
///
/// Callers must check `file.metadata()?.is_file()` on the returned descriptor
/// before reading if non-regular files must be rejected.
#[cfg(unix)]
pub fn open_read_only_nonblock(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, Mode, OFlags};

    Ok(File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

/// Opens `path` read-only without blocking on Unix FIFOs, following symlinks.
///
/// Callers must check `file.metadata()?.is_file()` on the returned handle
/// before reading if non-regular files must be rejected.
#[cfg(not(unix))]
pub fn open_read_only_nonblock(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new().read(true).open(path)
}

/// Opens an existing regular file for reading without following symlinks or
/// blocking on non-regular files such as FIFOs.
///
/// On Unix this uses `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and
/// verifies `metadata.is_file()` on the opened descriptor. On Windows this
/// opens with `FILE_FLAG_OPEN_REPARSE_POINT` and rejects reparse points and
/// non-regular files.
pub fn open_read_only(path: &Path) -> io::Result<File> {
    open(path, false)
}

/// Opens an existing regular file for reading while following symlinks, without
/// blocking on non-regular files such as FIFOs.
///
/// On Unix this uses `O_RDONLY | O_NONBLOCK | O_CLOEXEC` and verifies
/// `metadata.is_file()` on the opened descriptor. On Windows this opens the
/// target and verifies `metadata.is_file()`.
pub fn open_read_only_following_symlinks(path: &Path) -> io::Result<File> {
    open_following_symlinks(path)
}

/// Reads an existing regular file up to `max_bytes` without following symlinks
/// or blocking on non-regular files such as FIFOs.
///
/// Built on [`open_read_only`] plus `metadata.len()` and `Read::take(max_bytes + 1)`
/// checks so oversized or concurrently growing files cannot allocate past the cap.
pub fn read_bounded(path: &Path, max_bytes: u64) -> io::Result<BoundedFile> {
    read_bounded_inner(path, max_bytes, false)
}

/// Reads an existing regular file up to `max_bytes` while following symlinks,
/// without blocking on non-regular files such as FIFOs or devices.
///
/// Built on [`open_read_only_following_symlinks`] plus `metadata.len()` and
/// `Read::take(max_bytes + 1)` checks.
pub fn read_bounded_following_symlinks(path: &Path, max_bytes: u64) -> io::Result<BoundedFile> {
    read_bounded_inner(path, max_bytes, true)
}

/// Reads an already-opened [`File`] up to `max_bytes`, preallocating capacity
/// from `size_hint` (plus one byte for the EOF probe) capped at
/// `max_bytes.saturating_add(1)` via `try_reserve_exact`.
///
/// When `size_hint` is `None`, queries `file.metadata()` on a best-effort basis
/// to size the initial buffer. Returns `Ok(Some(bytes))` when the file fits
/// within `max_bytes`, or `Ok(None)` when either the size hint or the bytes
/// read exceed `max_bytes`.
pub fn read_bounded_from_file(
    file: File,
    size_hint: Option<u64>,
    max_bytes: u64,
) -> io::Result<Option<Vec<u8>>> {
    let hint = size_hint.or_else(|| file.metadata().ok().map(|meta| meta.len()));
    read_bounded_from_reader(file, hint, max_bytes)
}

fn read_bounded_from_reader<R: Read>(
    reader: R,
    size_hint: Option<u64>,
    max_bytes: u64,
) -> io::Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    if let Some(len) = size_hint {
        if len > max_bytes {
            return Ok(None);
        }
        let reserve_len = len.saturating_add(1).min(max_bytes.saturating_add(1));
        let cap = usize::try_from(reserve_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "file length exceeds addressable memory",
            )
        })?;
        data.try_reserve_exact(cap)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    }
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)?;
    if u64::try_from(data.len()).is_ok_and(|len| len <= max_bytes) {
        Ok(Some(data))
    } else {
        Ok(None)
    }
}

fn read_bounded_inner(
    path: &Path,
    max_bytes: u64,
    follow_symlinks: bool,
) -> io::Result<BoundedFile> {
    let opened = if follow_symlinks {
        open_following_symlinks_with_metadata(path)
    } else {
        open_with_metadata(path, false)
    };
    let (file, metadata) = match opened {
        Ok(pair) => pair,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BoundedFile::NotFound),
        Err(err) if is_not_regular_error(path, &err, follow_symlinks) => {
            return Ok(BoundedFile::NotRegular);
        }
        Err(err) => return Err(err),
    };
    match read_bounded_from_file(file, Some(metadata.len()), max_bytes)? {
        Some(data) => Ok(BoundedFile::Bytes(data)),
        None => Ok(BoundedFile::TooLarge),
    }
}

fn is_not_regular_error(path: &Path, err: &io::Error, follow_symlinks: bool) -> bool {
    if err.kind() == io::ErrorKind::InvalidData {
        return true;
    }
    #[cfg(unix)]
    {
        let _ = path;
        if !follow_symlinks && err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
            return true;
        }
        if err.raw_os_error() == Some(rustix::io::Errno::ISDIR.raw_os_error()) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        let _ = follow_symlinks;
        if err.kind() == io::ErrorKind::PermissionDenied
            && std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file())
        {
            return true;
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (path, follow_symlinks);
    false
}

pub(crate) fn open(path: &Path, writable: bool) -> io::Result<File> {
    open_with_metadata(path, writable).map(|(file, _)| file)
}

fn open_following_symlinks(path: &Path) -> io::Result<File> {
    open_following_symlinks_with_metadata(path).map(|(file, _)| file)
}

#[cfg(unix)]
pub(crate) fn open_with_metadata(path: &Path, writable: bool) -> io::Result<(File, Metadata)> {
    use rustix::fs::{open, Mode, OFlags};

    let access = if writable {
        OFlags::RDWR | OFlags::CREATE
    } else {
        OFlags::RDONLY
    };
    let file = File::from(open(
        path,
        access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
    )?);
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

#[cfg(unix)]
fn open_following_symlinks_with_metadata(path: &Path) -> io::Result<(File, Metadata)> {
    use rustix::fs::{open, Mode, OFlags};

    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

#[cfg(windows)]
pub(crate) fn open_with_metadata(path: &Path, writable: bool) -> io::Result<(File, Metadata)> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .create(writable)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    let is_regular =
        metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0;
    require_regular(file, metadata, is_regular)
}

#[cfg(windows)]
fn open_following_symlinks_with_metadata(path: &Path) -> io::Result<(File, Metadata)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_with_metadata(path: &Path, writable: bool) -> io::Result<(File, Metadata)> {
    use std::fs::OpenOptions;

    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .create(writable)
        .truncate(false)
        .open(path)?;
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

#[cfg(not(any(unix, windows)))]
fn open_following_symlinks_with_metadata(path: &Path) -> io::Result<(File, Metadata)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

fn require_regular(file: File, metadata: Metadata, regular: bool) -> io::Result<(File, Metadata)> {
    if regular {
        Ok((file, metadata))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "pqvcs-regular-file-test-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_bounded_handles_regular_missing_oversized_and_dir() {
        let dir = TempDir::new();
        let file = dir.path().join("data");
        fs::write(&file, b"hello").unwrap();

        assert_eq!(
            read_bounded(&file, 5).unwrap(),
            BoundedFile::Bytes(b"hello".to_vec())
        );
        assert_eq!(read_bounded(&file, 4).unwrap(), BoundedFile::TooLarge);
        assert_eq!(
            read_bounded(&dir.path().join("missing"), 16).unwrap(),
            BoundedFile::NotFound
        );
        assert_eq!(
            read_bounded(dir.path(), 16).unwrap(),
            BoundedFile::NotRegular
        );
    }

    #[test]
    fn open_with_metadata_returns_length_and_rejects_directories() {
        let dir = TempDir::new();
        let file = dir.path().join("data");
        fs::write(&file, b"hello world").unwrap();

        let (mut opened, metadata) = open_with_metadata(&file, false).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.len(), 11);
        let mut buf = Vec::new();
        opened.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello world");

        assert!(open_with_metadata(dir.path(), false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_rejects_fifo_and_symlinks_without_blocking() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new();
        let regular = dir.path().join("regular");
        fs::write(&regular, b"ok").unwrap();
        let link_to_regular = dir.path().join("link-regular");
        symlink(&regular, &link_to_regular).unwrap();

        let fifo = dir.path().join("fifo");
        let status = std::process::Command::new("mkfifo")
            .args(["-m", "0600"])
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed for {}", fifo.display());
        let link_to_fifo = dir.path().join("link-fifo");
        symlink(&fifo, &link_to_fifo).unwrap();
        let link_to_dev = dir.path().join("link-dev");
        symlink("/dev/null", &link_to_dev).unwrap();

        assert_eq!(read_bounded(&fifo, 16).unwrap(), BoundedFile::NotRegular);
        assert_eq!(
            read_bounded(&link_to_regular, 16).unwrap(),
            BoundedFile::NotRegular
        );
        assert_eq!(
            read_bounded(&link_to_fifo, 16).unwrap(),
            BoundedFile::NotRegular
        );
        assert_eq!(
            read_bounded(&link_to_dev, 16).unwrap(),
            BoundedFile::NotRegular
        );

        assert_eq!(
            read_bounded_following_symlinks(&link_to_regular, 16).unwrap(),
            BoundedFile::Bytes(b"ok".to_vec())
        );
        assert_eq!(
            read_bounded_following_symlinks(&fifo, 16).unwrap(),
            BoundedFile::NotRegular
        );
        assert_eq!(
            read_bounded_following_symlinks(&link_to_fifo, 16).unwrap(),
            BoundedFile::NotRegular
        );
        assert_eq!(
            read_bounded_following_symlinks(&link_to_dev, 16).unwrap(),
            BoundedFile::NotRegular
        );
    }

    struct CountingReader<'a> {
        data: &'a [u8],
        pos: usize,
        reads: usize,
    }

    impl<'a> CountingReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                reads: 0,
            }
        }
    }

    impl Read for CountingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            let remaining = &self.data[self.pos..];
            let n = remaining.len().min(buf.len());
            buf[..n].copy_from_slice(&remaining[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn read_bounded_preallocates_len_plus_one_and_completes_in_two_reads() {
        for &len in &[97usize, 260, 7_819] {
            let payload = vec![b'x'; len];
            let mut reader = CountingReader::new(&payload);
            let bytes = read_bounded_from_reader(&mut reader, Some(len as u64), 65_536)
                .unwrap()
                .expect("payload within limit");
            assert_eq!(bytes.len(), len);
            assert_eq!(
                reader.reads, 2,
                "expected 1 data read + 1 EOF probe for {len}-byte payload"
            );
            assert_eq!(
                bytes.capacity(),
                len + 1,
                "expected exact len + 1 preallocation with zero reallocations for {len}-byte payload"
            );
        }
    }

    #[test]
    fn read_bounded_from_file_enforces_exact_cap_and_handles_stale_or_missing_hints() {
        let dir = TempDir::new();
        let file_path = dir.path().join("payload");
        let payload = vec![0xAB; 7_819];
        fs::write(&file_path, &payload).unwrap();

        // Exact cap succeeds with len + 1 capacity and no reallocation.
        let file = open_read_only(&file_path).unwrap();
        let bytes = read_bounded_from_file(file, Some(payload.len() as u64), 7_819)
            .unwrap()
            .expect("exact cap should succeed");
        assert_eq!(bytes, payload);
        assert_eq!(bytes.capacity(), payload.len() + 1);

        // Exceeding max_bytes by 1 byte is rejected with accurate size_hint.
        let file = open_read_only(&file_path).unwrap();
        assert_eq!(
            read_bounded_from_file(file, Some(payload.len() as u64), 7_818).unwrap(),
            None
        );

        // Exceeding max_bytes by 1 byte is rejected even with a stale smaller hint
        // (simulating concurrent growth after metadata()).
        let file = open_read_only(&file_path).unwrap();
        assert_eq!(
            read_bounded_from_file(file, Some(7_818), 7_818).unwrap(),
            None
        );

        // Missing size_hint queries file.metadata() and still preallocates + rejects +1 byte.
        let file = open_read_only(&file_path).unwrap();
        let bytes = read_bounded_from_file(file, None, 7_819)
            .unwrap()
            .expect("exact cap with None hint should succeed");
        assert_eq!(bytes.len(), 7_819);
        assert_eq!(bytes.capacity(), 7_820);

        let file = open_read_only(&file_path).unwrap();
        assert_eq!(read_bounded_from_file(file, None, 7_818).unwrap(), None);

        // Empty file with zero cap succeeds.
        let empty_path = dir.path().join("empty");
        fs::write(&empty_path, b"").unwrap();
        let file = open_read_only(&empty_path).unwrap();
        assert_eq!(
            read_bounded_from_file(file, Some(0), 0).unwrap(),
            Some(Vec::new())
        );
    }
}
