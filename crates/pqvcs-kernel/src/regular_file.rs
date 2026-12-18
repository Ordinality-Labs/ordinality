//! Non-blocking, no-follow regular-file opening and bounded reading.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Opens `path` without following symlinks or blocking on FIFOs/devices and
/// verifies that the opened descriptor refers to a regular file.
#[cfg(unix)]
pub fn open(path: &Path, writable: bool) -> io::Result<File> {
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
    require_regular(file, metadata.is_file())
}

/// Opens `path` without following reparse points and verifies that the opened
/// handle refers to a regular file.
#[cfg(windows)]
pub fn open(path: &Path, writable: bool) -> io::Result<File> {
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
    require_regular(
        file,
        metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
    )
}

/// Opens `path` as a regular file (without following symlinks or blocking on
/// FIFOs/devices) and reads at most `max_bytes` bytes.
///
/// Returns [`io::ErrorKind::InvalidData`] if `path` is not a regular file or
/// if its length exceeds `max_bytes`.
pub fn read_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open(path, false)?;
    if file.metadata()?.len() > max_bytes {
        return Err(file_too_large(max_bytes));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > max_bytes) {
        return Err(file_too_large(max_bytes));
    }
    Ok(bytes)
}

fn file_too_large(max_bytes: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("file exceeds maximum size of {max_bytes} bytes"),
    )
}

fn require_regular(file: File, regular: bool) -> io::Result<File> {
    if regular {
        Ok(file)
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

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "pqvcs-kernel-regular-file-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_bounded_accepts_exact_limit_and_rejects_one_byte_over() {
        let dir = TempDir::new("bounds");
        let exact = dir.0.join("exact");
        fs::write(&exact, vec![b'a'; 16]).unwrap();
        assert_eq!(read_bounded(&exact, 16).unwrap(), vec![b'a'; 16]);

        let over = dir.0.join("over");
        fs::write(&over, vec![b'b'; 17]).unwrap();
        let err = read_bounded(&over, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds maximum size"));
    }

    #[test]
    fn read_bounded_returns_not_found_and_rejects_directory() {
        let dir = TempDir::new("kind");
        let missing = dir.0.join("missing");
        assert_eq!(
            read_bounded(&missing, 16).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let err = read_bounded(&dir.0, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_rejects_symlink_and_fifo_without_blocking() {
        let dir = TempDir::new("unix-special");
        let target = dir.0.join("target");
        fs::write(&target, b"ok").unwrap();
        let link = dir.0.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_bounded(&link, 16).is_err());

        let fifo = dir.0.join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let err = read_bounded(&fifo, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
